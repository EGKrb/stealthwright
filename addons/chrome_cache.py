"""Chrome's HTTP cache on disk, read and written in Chrome's own format.

Chrome keeps its HTTP cache in one of two formats, both handled here:

- the block-file cache, Chrome's cache on Windows: "index" (a hash table of entries and the
  eviction lists), "data_0" (eviction list nodes), "data_1" to "data_3" (blocks of 256 B, 1 KB
  and 4 KB), "f_xxxxxx" (one file per stream over 16 KB);
- the simple cache, on Linux, macOS and Android: one file per entry ("<hash>_0"), and an index
  ("index-dir/the-real-index") that Chrome rebuilds from the entry files when it is missing.

An entry has Chrome's key (the network partition, then the URL), the response as Chrome
serializes it (net::HttpResponseInfo: times, headers, Vary digest, address, ALPN...) in stream 0
and the body in stream 1. A cache directory of a Chrome profile (<profile>/Default/Cache/
Cache_Data) can then be shared with the browser: entries Chrome wrote are read here, entries
written here are served by Chrome.

Chrome must be closed to write: it maps the block-file index in memory (and on Windows opens
its files for exclusive writing) and keeps the simple index in memory. While it runs, the
cache is read only (writable() is False).

Sources: net/disk_cache/blockfile (disk_format.h, addr.h, block_files.cc, rankings.cc,
eviction.cc, entry_impl.cc, backend_impl.cc), net/disk_cache/simple (simple_entry_format.h,
simple_synchronous_entry.cc, simple_util.cc), net/http (http_cache.cc, http_response_info.cc,
http_response_headers.cc, http_vary_data.cc), base/pickle.cc, base/third_party/superfasthash.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
import threading
import time
import zlib
from contextlib import contextmanager, suppress
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

__all__ = ["BlockfileCache", "SimpleCache", "StoredResponse", "cache_key", "open_cache", "persistent_hash",
           "vary_digest"]

# base::Time internal values count microseconds from 1601-01-01 UTC.
EPOCH_DELTA_US = 11644473600 * 1000000


def chrome_time(seconds: Optional[float] = None) -> int:
    return int(round((time.time() if seconds is None else seconds) * 1000000)) + EPOCH_DELTA_US


def unix_time(value: int) -> float:
    return (value - EPOCH_DELTA_US) / 1000000


def persistent_hash(data: bytes) -> int:
    """base::PersistentHash: Paul Hsieh's SuperFastHash, as Chromium has it (signed chars)."""
    length = len(data)
    if length <= 0:
        return 0
    mask = 0xFFFFFFFF
    value = length
    rem = length & 3
    position = 0
    for _ in range(length >> 2):
        value = (value + (data[position] | data[position + 1] << 8)) & mask
        tmp = (((data[position + 2] | data[position + 3] << 8) << 11) ^ value) & mask
        value = ((value << 16) & mask) ^ tmp
        position += 4
        value = (value + (value >> 11)) & mask

    def signed(byte: int) -> int:
        return (byte - 256 if byte > 127 else byte) & mask

    if rem == 3:
        value = (value + (data[position] | data[position + 1] << 8)) & mask
        value ^= (value << 16) & mask
        value ^= (signed(data[position + 2]) << 18) & mask
        value = (value + (value >> 11)) & mask
    elif rem == 2:
        value = (value + (data[position] | data[position + 1] << 8)) & mask
        value ^= (value << 11) & mask
        value = (value + (value >> 17)) & mask
    elif rem == 1:
        value = (value + signed(data[position])) & mask
        value ^= (value << 10) & mask
        value = (value + (value >> 1)) & mask
    value ^= (value << 3) & mask
    value = (value + (value >> 5)) & mask
    value ^= (value << 4) & mask
    value = (value + (value >> 17)) & mask
    value ^= (value << 25) & mask
    value = (value + (value >> 6)) & mask
    return value


# --- keys ----------------------------------------------------------------------------------------

def cache_key(url: str, top_frame_site: str, frame_site: Optional[str] = None,
              cross_site_navigation: bool = False) -> str:
    """Chrome's cache key (HttpCache::GenerateCacheKey, split cache): the credentials mode, the
    upload id, the network isolation key ("<top frame site> <frame site>", "cn_" before it for a
    main-frame navigation from a cross-site page) and the URL without its fragment.

    Sites are schemeful: "https://example.com" (scheme and registrable domain, no port).
    """
    prefix = "_dk_" + ("cn_" if cross_site_navigation else "")
    return f"1/0/{prefix}{top_frame_site} {frame_site or top_frame_site} {url.split('#')[0]}"


def vary_digest(names: Sequence[str], request_headers: Any) -> bytes:
    """HttpVaryData: SHA-256 of the request's value of each header Vary names, each followed by a
    newline (an absent header counts as empty)."""
    lowered = {key.lower(): value for key, value in request_headers.items()}
    digest = hashlib.sha256()
    for name in names:
        value = lowered.get(name.lower())
        digest.update(((value or "") + "\n").encode("latin-1", "replace"))
    return digest.digest()


# --- base::Pickle --------------------------------------------------------------------------------

class _PickleWriter:
    def __init__(self):
        self.payload = bytearray()

    def _align(self) -> None:
        self.payload += b"\0" * (-len(self.payload) % 4)

    def int(self, value: int) -> None:
        self.payload += struct.pack("<i", value)

    def uint32(self, value: int) -> None:
        self.payload += struct.pack("<I", value & 0xFFFFFFFF)

    def uint16(self, value: int) -> None:
        self.payload += struct.pack("<H", value)
        self._align()

    def int64(self, value: int) -> None:
        self.payload += struct.pack("<q", value)

    def string(self, value: bytes) -> None:
        self.int(len(value))
        self.payload += value
        self._align()

    def data(self) -> bytes:
        return struct.pack("<I", len(self.payload)) + bytes(self.payload)


class _PickleReader:
    def __init__(self, data: bytes):
        size = struct.unpack_from("<I", data, 0)[0]
        header = 4
        if header + size > len(data):
            raise ValueError("truncated pickle")
        self.data = data[header:header + size]
        self.position = 0

    def _take(self, size: int) -> bytes:
        if self.position + size > len(self.data):
            raise ValueError("truncated pickle")
        chunk = self.data[self.position:self.position + size]
        self.position += size + (-size % 4)
        return chunk

    def int(self) -> int:
        return struct.unpack("<i", self._take(4))[0]

    def uint32(self) -> int:
        return struct.unpack("<I", self._take(4))[0]

    def uint16(self) -> int:
        return struct.unpack("<H", self._take(2))[0]

    def int64(self) -> int:
        return struct.unpack("<q", self._take(8))[0]

    def string(self) -> bytes:
        size = self.int()
        if size < 0:
            raise ValueError("bad string")
        return self._take(size)


# --- net::HttpResponseInfo -----------------------------------------------------------------------

RESPONSE_INFO_VERSION = 3
HAS_CERT = 1 << 8
HAS_SECURITY_BITS = 1 << 9
HAS_CERT_STATUS = 1 << 10
HAS_VARY_DATA = 1 << 11
TRUNCATED = 1 << 12
WAS_SPDY = 1 << 13
WAS_ALPN = 1 << 14
WAS_PROXY = 1 << 15
HAS_SSL_CONNECTION_STATUS = 1 << 16
HAS_ALPN_NEGOTIATED_PROTOCOL = 1 << 17
HAS_CONNECTION_INFO = 1 << 18
HAS_SIGNED_CERTIFICATE_TIMESTAMPS = 1 << 21
HAS_EXTRA_FLAGS = 1 << 31
EXTRA_HAS_ORIGINAL_RESPONSE_TIME = 1 << 2
VARY_SHA256 = 1
# net::SSLConnectionStatus: the protocol version above bit 20, the cipher suite below bit 16.
SSL_CONNECTION_VERSION_SHIFT = 20
SSL_CONNECTION_VERSIONS = {"TLSv1": 3, "TLSv1.1": 4, "TLSv1.2": 5, "TLSv1.3": 6, "QUIC": 7}
# The cipher suites Chrome offers, by IANA name and by OpenSSL name.
CIPHER_SUITES = {
    "TLS_AES_128_GCM_SHA256": 0x1301, "TLS_AES_256_GCM_SHA384": 0x1302, "TLS_CHACHA20_POLY1305_SHA256": 0x1303,
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": 0xC02B, "ECDHE-ECDSA-AES128-GCM-SHA256": 0xC02B,
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": 0xC02F, "ECDHE-RSA-AES128-GCM-SHA256": 0xC02F,
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": 0xC02C, "ECDHE-ECDSA-AES256-GCM-SHA384": 0xC02C,
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": 0xC030, "ECDHE-RSA-AES256-GCM-SHA384": 0xC030,
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": 0xCCA9, "ECDHE-ECDSA-CHACHA20-POLY1305": 0xCCA9,
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": 0xCCA8, "ECDHE-RSA-CHACHA20-POLY1305": 0xCCA8,
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA": 0xC013, "ECDHE-RSA-AES128-SHA": 0xC013,
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA": 0xC014, "ECDHE-RSA-AES256-SHA": 0xC014,
    "TLS_RSA_WITH_AES_128_GCM_SHA256": 0x009C, "AES128-GCM-SHA256": 0x009C,
    "TLS_RSA_WITH_AES_256_GCM_SHA384": 0x009D, "AES256-GCM-SHA384": 0x009D,
    "TLS_RSA_WITH_AES_128_CBC_SHA": 0x002F, "AES128-SHA": 0x002F,
    "TLS_RSA_WITH_AES_256_CBC_SHA": 0x0035, "AES256-SHA": 0x0035,
}


def ssl_connection_status(version: str, cipher: str) -> int:
    """The SSLConnectionStatus of a protocol version and cipher suite, as curl names them (0 if
    one is unknown)."""
    if version not in SSL_CONNECTION_VERSIONS or cipher not in CIPHER_SUITES:
        return 0
    return SSL_CONNECTION_VERSIONS[version] << SSL_CONNECTION_VERSION_SHIFT | CIPHER_SUITES[cipher]

# HttpConnectionInfo values by ALPN.
CONNECTION_INFO = {"http/1.1": 1, "h2": 4, "h3": 40}
# curl's CURLINFO_HTTP_VERSION values by ALPN, and back.
HTTP_VERSIONS = {"http/1.1": 2, "h2": 3, "h3": 30}
ALPN_BY_HTTP_VERSION = {value: key for key, value in HTTP_VERSIONS.items()}
# The headers Chrome leaves out of a cached response (HttpResponseInfo::Persist with
# skip_transient_headers).
TRANSIENT_HEADERS = {"connection", "proxy-connection", "keep-alive", "trailer", "transfer-encoding", "upgrade",
                     "www-authenticate", "proxy-authenticate", "set-cookie", "set-cookie2", "clear-site-data",
                     "strict-transport-security", "content-range"}


class StoredResponse:
    """A cached response as Chrome stores it. body is as on the wire (still encoded per
    Content-Encoding) for an entry Chrome wrote."""

    def __init__(self, key: str, status: int, reason: str, headers: List[Tuple[str, str]], body: bytes,
                 request_time: float, response_time: float, vary: Optional[bytes] = None,
                 alpn: str = "h2", remote: Tuple[str, int] = ("", 0), truncated: bool = False,
                 vary_kind: Optional[int] = None, certificates: Sequence[bytes] = (), cert_status: int = 0,
                 connection_status: int = 0):
        self.key = key
        self.status = status
        self.reason = reason
        self.headers = headers
        self.body = body
        self.request_time = request_time
        self.response_time = response_time
        self.vary = vary
        self.vary_kind = vary_kind if vary_kind is not None else (VARY_SHA256 if vary is not None else None)
        self.alpn = alpn
        self.remote = remote
        self.truncated = truncated
        # The server's certificate chain (DER, the leaf first), as net::SSLInfo keeps it.
        self.certificates = list(certificates)
        self.cert_status = cert_status
        self.connection_status = connection_status

    @property
    def url(self) -> str:
        return self.key.rsplit(" ", 1)[-1] if " " in self.key else self.key.split("/", 2)[-1]

    @property
    def http_version(self) -> int:
        return HTTP_VERSIONS.get(self.alpn, 2)

    def response_info(self) -> bytes:
        """Stream 0: the pickled net::HttpResponseInfo."""
        flags = RESPONSE_INFO_VERSION | HAS_CONNECTION_INFO
        if self.vary is not None:
            flags |= HAS_VARY_DATA
        if self.alpn in ("h2", "h3"):
            flags |= WAS_SPDY | WAS_ALPN | HAS_ALPN_NEGOTIATED_PROTOCOL
        elif self.alpn == "http/1.1" and self.url.startswith("https:"):
            flags |= WAS_ALPN | HAS_ALPN_NEGOTIATED_PROTOCOL
        if self.truncated:
            flags |= TRUNCATED
        if self.certificates:
            flags |= HAS_CERT | HAS_CERT_STATUS
            if self.connection_status:
                flags |= HAS_SSL_CONNECTION_STATUS
        pickle = _PickleWriter()
        pickle.uint32(flags)
        pickle.int64(chrome_time(self.request_time))
        pickle.int64(chrome_time(self.response_time))
        status_line = f"HTTP/1.1 {self.status}" + (f" {self.reason}" if self.reason and self.alpn == "http/1.1" else "")
        lines = [status_line] + [f"{name}:{value}" for name, value in self.headers
                                 if name.lower() not in TRANSIENT_HEADERS]
        pickle.string(("\0".join(lines) + "\0\0").encode("latin-1", "replace"))
        if self.certificates:  # X509Certificate::Persist, then the rest of SSLInfo
            pickle.int(len(self.certificates))
            for certificate in self.certificates:
                pickle.string(certificate)
            pickle.uint32(self.cert_status)
            if self.connection_status:
                pickle.uint32(self.connection_status)  # an int in Chrome, same bytes
        if self.vary is not None:
            pickle.int(VARY_SHA256)
            pickle.payload += self.vary
        pickle.string(self.remote[0].encode())
        pickle.uint16(self.remote[1])
        if flags & HAS_ALPN_NEGOTIATED_PROTOCOL:
            pickle.string(self.alpn.encode())
        pickle.int(CONNECTION_INFO.get(self.alpn, 0))
        return pickle.data()

    @classmethod
    def from_streams(cls, key: str, info: bytes, body: bytes) -> "StoredResponse":
        pickle = _PickleReader(info)
        flags = pickle.uint32()
        extra = pickle.int() if flags & HAS_EXTRA_FLAGS else 0
        if not 1 <= flags & 0xFF <= RESPONSE_INFO_VERSION:
            raise ValueError("unknown response info version")
        request_time = unix_time(pickle.int64())
        response_time = unix_time(pickle.int64())
        if extra & EXTRA_HAS_ORIGINAL_RESPONSE_TIME:
            pickle.int64()
        raw = pickle.string().decode("latin-1")
        lines = [line for line in raw.split("\0") if line]
        if not lines:
            raise ValueError("no status line")
        parts = lines[0].split(" ", 2)
        status, reason = int(parts[1]), parts[2] if len(parts) > 2 else ""
        headers = []
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers.append((name.strip(), value.strip()))
        certificates, cert_status, connection_status = [], 0, 0
        if flags & HAS_CERT:
            certificates = [pickle.string() for _ in range(pickle.int())]
        if flags & HAS_CERT_STATUS:
            cert_status = pickle.uint32()
        if flags & HAS_SECURITY_BITS:
            pickle.int()
        if flags & HAS_SSL_CONNECTION_STATUS:
            connection_status = pickle.int() & 0xFFFFFFFF
        if flags & HAS_SIGNED_CERTIFICATE_TIMESTAMPS:
            raise ValueError("signed certificate timestamps")  # not written by current Chrome
        vary, vary_kind = None, None
        if flags & HAS_VARY_DATA:
            vary_kind = pickle.int()
            size = 32 if vary_kind == VARY_SHA256 else 16
            vary = pickle.data[pickle.position:pickle.position + size]
            pickle.position += size
        host = pickle.string().decode("latin-1")
        port = pickle.uint16()
        alpn = pickle.string().decode("latin-1") if flags & HAS_ALPN_NEGOTIATED_PROTOCOL else ""
        connection = pickle.int() if flags & HAS_CONNECTION_INFO else 0
        if not alpn:
            alpn = {4: "h2", 40: "h3"}.get(connection, "http/1.1")
        return cls(key, status, reason, headers, body, request_time, response_time, vary=vary, alpn=alpn,
                   remote=(host, port), truncated=bool(flags & TRUNCATED), vary_kind=vary_kind,
                   certificates=certificates, cert_status=cert_status, connection_status=connection_status)

    def vary_matches(self, request_headers: Any) -> bool:
        """HttpVaryData::MatchesRequest for an entry Chrome wrote."""
        names = [name.strip() for key, value in self.headers if key.lower() == "vary" for name in value.split(",")
                 if name.strip()]
        if any(name == "*" or name.lower() == "authorization" for name in names):
            return False
        if self.vary_kind is None:
            return True  # no Vary data: no check (as Chrome)
        if self.vary_kind != VARY_SHA256:
            return False  # an old MD5 digest: revalidated by Chrome as well
        return vary_digest(names, request_headers) == self.vary


def _http_version_alpn(http_version: int) -> str:
    return ALPN_BY_HTTP_VERSION.get(http_version, "http/1.1")


# --- the block-file cache ------------------------------------------------------------------------

INDEX_MAGIC = 0xC103CAC3
INDEX_VERSION = 0x30000
BLOCK_MAGIC = 0xC104CAC3
BLOCK_VERSION = 0x20000
INDEX_HEADER_SIZE = 368  # IndexHeader, LruData included
BLOCK_HEADER_SIZE = 8192
MAX_BLOCKS = (BLOCK_HEADER_SIZE - 80) * 8
MAX_NUM_BLOCKS = 4
MAX_BLOCK_SIZE = 16384
MAX_INTERNAL_KEY = 927
BASE_TABLE_LEN = 0x10000
FIRST_ADDITIONAL_FILE = 4
MAX_BLOCK_FILE = 255
EXTERNAL, RANKINGS, BLOCK_256, BLOCK_1K, BLOCK_4K = 0, 1, 2, 3, 4
BLOCK_SIZES = {RANKINGS: 36, BLOCK_256: 256, BLOCK_1K: 1024, BLOCK_4K: 4096}
NO_USE, LOW_USE, HIGH_USE, DELETED = 0, 1, 2, 4
HIGH_USE_COUNT = 10
ENTRY_NORMAL, ENTRY_EVICTED = 0, 1
PARENT_ENTRY = 1
MAP_TYPES = (4, 3, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0)  # free blocks at the end of a nibble
ENTRY_FORMAT = "<IIIiiiQiI4i4II4iI"  # EntryStore up to the key (96 bytes)
NODE_FORMAT = "<QQIIIiI"  # RankingsNode (36 bytes)


def _address(file_type: int, blocks: int, file: int, start: int) -> int:
    return 0x80000000 | file_type << 28 | (blocks - 1) << 24 | file << 16 | start


def _file_type(address: int) -> int:
    return (address >> 28) & 7


def _blocks(address: int) -> int:
    return ((address >> 24) & 3) + 1


def _file_number(address: int) -> int:
    return (address >> 16) & 0xFF


def _start(address: int) -> int:
    return address & 0xFFFF


def _required_type(size: int) -> int:
    if size < 1024:
        return BLOCK_256
    if size < 4096:
        return BLOCK_1K
    if size <= 4096 * 4:
        return BLOCK_4K
    return EXTERNAL


def _entry_blocks(key_length: int) -> int:
    """EntryImpl::NumBlocksForEntry."""
    inline = 256 - 96
    if key_length < inline or key_length > MAX_INTERNAL_KEY:
        return 1
    return (key_length - inline) // 256 + 2


def _list_for(reuse_count: int, state: int) -> int:
    if state == ENTRY_EVICTED:
        return DELETED
    if not reuse_count:
        return NO_USE
    return LOW_USE if reuse_count < HIGH_USE_COUNT else HIGH_USE


class _Entry:
    """An EntryStore."""

    def __init__(self, address: int, raw: bytes):
        self.address = address
        self.raw = bytearray(raw)
        (self.hash, self.next, self.rankings_node, self.reuse_count, self.refetch_count, self.state,
         self.creation_time, self.key_length, self.long_key, *rest) = struct.unpack_from(ENTRY_FORMAT, raw, 0)
        self.data_size = list(rest[0:4])
        self.data_addr = list(rest[4:8])
        self.flags = rest[8]
        self.self_hash = struct.unpack_from("<I", raw, 92)[0]

    def valid(self) -> bool:
        return not self.self_hash or self.self_hash == persistent_hash(bytes(self.raw[:92]))

    def pack(self) -> bytes:
        struct.pack_into(ENTRY_FORMAT[:-1], self.raw, 0, self.hash, self.next, self.rankings_node, self.reuse_count,
                         self.refetch_count, self.state, self.creation_time, self.key_length, self.long_key,
                         *self.data_size, *self.data_addr, self.flags, 0, 0, 0, 0)
        struct.pack_into("<I", self.raw, 92, persistent_hash(bytes(self.raw[:92])))
        return bytes(self.raw)


class _Node:
    """A RankingsNode."""

    def __init__(self, address: int, raw: bytes = b"\0" * 36):
        self.address = address
        self.last_used, self.last_modified, self.next, self.prev, self.contents, self.dirty, self.self_hash = \
            struct.unpack(NODE_FORMAT, raw)
        self.raw = bytes(raw)

    def valid(self) -> bool:
        return not self.self_hash or self.self_hash == persistent_hash(self.raw[:32])

    def pack(self) -> bytes:
        head = struct.pack("<QQIIIi", self.last_used, self.last_modified, self.next, self.prev, self.contents,
                           self.dirty)
        return head + struct.pack("<I", persistent_hash(head))


class _BlockFile:
    """A data_N file and its BlockFileHeader."""

    def __init__(self, path: str, write: bool):
        self.path = path
        self.file = open(path, "r+b" if write else "rb")
        self.header = bytearray(self.file.read(BLOCK_HEADER_SIZE))
        if len(self.header) < BLOCK_HEADER_SIZE or struct.unpack_from("<II", self.header, 0) != (BLOCK_MAGIC,
                                                                                                    BLOCK_VERSION):
            self.file.close()
            raise ValueError(f"not a block file: {path}")
        self.dirty = False

    def field(self, offset: int) -> int:
        return struct.unpack_from("<i", self.header, offset)[0]

    def set_field(self, offset: int, value: int) -> None:
        struct.pack_into("<i", self.header, offset, value)
        self.dirty = True

    entry_size = property(lambda self: self.field(12))
    next_file = property(lambda self: struct.unpack_from("<h", self.header, 10)[0])
    max_entries = property(lambda self: self.field(20))

    def map_word(self, index: int) -> int:
        return struct.unpack_from("<I", self.header, 80 + 4 * index)[0]

    def set_map_word(self, index: int, value: int) -> None:
        struct.pack_into("<I", self.header, 80 + 4 * index, value)
        self.dirty = True

    def fix_counters(self) -> None:
        """BlockHeader::FixAllocationCounters."""
        empty = [0] * MAX_NUM_BLOCKS
        for index in range(self.max_entries // 32):
            word = self.map_word(index)
            for _ in range(8):
                kind = MAP_TYPES[word & 0xF]
                if kind:
                    empty[kind - 1] += 1
                word >>= 4
        for number in range(MAX_NUM_BLOCKS):
            self.set_field(24 + 4 * number, empty[number])
            self.set_field(40 + 4 * number, 0)

    def allocate(self, size: int) -> Optional[int]:
        """BlockHeader::CreateMapBlock: the first block of size free blocks, or None."""
        target = next((count for count in range(size, MAX_NUM_BLOCKS + 1) if self.field(24 + 4 * (count - 1)) > 0), 0)
        if not target:
            return None
        words = self.max_entries // 32
        current = self.field(40 + 4 * (target - 1))
        for _ in range(words):
            if current >= words:
                current = 0
            word = self.map_word(current)
            for nibble in range(8):
                if MAP_TYPES[(word >> (4 * nibble)) & 0xF] != target:
                    continue
                offset = nibble * 4 + 4 - target
                self.set_map_word(current, word | ((1 << size) - 1) << offset)
                self.set_field(16, self.field(16) + 1)
                self.set_field(40 + 4 * (target - 1), current)
                self.set_field(24 + 4 * (target - 1), self.field(24 + 4 * (target - 1)) - 1)
                if target != size:
                    self.set_field(24 + 4 * (target - size - 1), self.field(24 + 4 * (target - size - 1)) + 1)
                return current * 32 + offset
            current += 1
        self.fix_counters()  # the counters were wrong (as Chrome after a crash)
        return None

    def grow(self) -> bool:
        """BlockFiles::GrowBlockFile: 1024 more blocks, up to the maximum."""
        old = self.max_entries
        if old >= MAX_BLOCKS:
            return False
        new = min(old + 1024, MAX_BLOCKS)
        self.file.truncate(BLOCK_HEADER_SIZE + new * self.entry_size)
        self.set_field(20, new)
        self.fix_counters()
        return True

    def release(self, start: int, size: int) -> None:
        word, shift = divmod(start, 32)
        self.set_map_word(word, self.map_word(word) & ~(((1 << size) - 1) << shift))
        self.set_field(16, max(0, self.field(16) - 1))
        self.fix_counters()

    def read(self, offset: int, size: int) -> bytes:
        self.file.seek(offset)
        return self.file.read(size)

    def write(self, offset: int, data: bytes) -> None:
        self.file.seek(offset)
        self.file.write(data)

    def close(self) -> None:
        if self.dirty and self.file.writable():
            self.file.seek(0)
            self.file.write(self.header)
        self.file.close()


def _new_block_file(path: str, number: int, file_type: int) -> None:
    header = bytearray(BLOCK_HEADER_SIZE)
    struct.pack_into("<IIhhi", header, 0, BLOCK_MAGIC, BLOCK_VERSION, number, 0, BLOCK_SIZES[file_type])
    with open(path, "xb") as file:
        file.write(header)


class _Operation:
    """The files of a block-file cache, opened for one read or one change."""

    def __init__(self, directory: str, write: bool):
        self.directory = directory
        self.write_mode = write
        self.index = open(os.path.join(directory, "index"), "r+b" if write else "rb")
        self.header = bytearray(self.index.read(INDEX_HEADER_SIZE))
        magic, version = struct.unpack_from("<II", self.header, 0)
        if magic != INDEX_MAGIC or version != INDEX_VERSION:
            self.index.close()
            raise ValueError("not a Chrome block-file cache (version 3.0)")
        self.table_len = struct.unpack_from("<i", self.header, 28)[0] or BASE_TABLE_LEN
        self.files: Dict[int, _BlockFile] = {}
        self.nodes: Dict[int, _Node] = {}
        self.header_dirty = False

    # index header fields
    def field(self, offset: int, kind: str = "<i") -> int:
        return struct.unpack_from(kind, self.header, offset)[0]

    def set_field(self, offset: int, value: int, kind: str = "<i") -> None:
        struct.pack_into(kind, self.header, offset, value)
        self.header_dirty = True

    def bucket(self, entry_hash: int) -> int:
        return entry_hash & (self.table_len - 1)

    def table(self, bucket: int) -> int:
        self.index.seek(INDEX_HEADER_SIZE + 4 * bucket)
        return struct.unpack("<I", self.index.read(4))[0]

    def set_table(self, bucket: int, address: int) -> None:
        self.index.seek(INDEX_HEADER_SIZE + 4 * bucket)
        self.index.write(struct.pack("<I", address))

    # files
    def block_file(self, number: int) -> _BlockFile:
        if number not in self.files:
            self.files[number] = _BlockFile(os.path.join(self.directory, f"data_{number}"), self.write_mode)
        return self.files[number]

    def external(self, address: int) -> str:
        return os.path.join(self.directory, "f_%06x" % (address & 0x0FFFFFFF))

    def read(self, address: int, size: int) -> bytes:
        if not address & 0x80000000:
            return b""
        kind = _file_type(address)
        if kind == EXTERNAL:
            with open(self.external(address), "rb") as file:
                return file.read(size)
        if kind not in BLOCK_SIZES:
            raise ValueError("bad address")
        file = self.block_file(_file_number(address))
        data = file.read(BLOCK_HEADER_SIZE + _start(address) * BLOCK_SIZES[kind], size)
        if len(data) != size:
            raise ValueError("short read")
        return data

    def write(self, address: int, data: bytes) -> None:
        kind = _file_type(address)
        if kind == EXTERNAL:
            with open(self.external(address), "wb") as file:
                file.write(data)
            return
        self.block_file(_file_number(address)).write(BLOCK_HEADER_SIZE + _start(address) * BLOCK_SIZES[kind], data)

    # allocation
    def allocate(self, file_type: int, blocks: int) -> int:
        """BlockFiles::CreateBlock: in the file of this type, a file it grows, or the next one."""
        number = file_type - 1
        while True:
            file = self.block_file(number)
            start = file.allocate(blocks)
            if start is None and file.grow():
                start = file.allocate(blocks)
            if start is not None:
                return _address(file_type, blocks, number, start)
            following = file.next_file
            if not following:
                following = next((n for n in range(FIRST_ADDITIONAL_FILE, MAX_BLOCK_FILE + 1)
                                  if not os.path.exists(os.path.join(self.directory, f"data_{n}"))), 0)
                if not following:
                    raise OSError("the cache is full")
                _new_block_file(os.path.join(self.directory, f"data_{following}"), following, file_type)
                struct.pack_into("<h", file.header, 10, following)
                file.dirty = True
            number = following

    def allocate_data(self, size: int) -> int:
        """EntryImpl::CreateBlock: blocks for up to 16 KB, else a file of its own."""
        kind = _required_type(size)
        if kind != EXTERNAL:
            return self.allocate(kind, (size + BLOCK_SIZES[kind] - 1) // BLOCK_SIZES[kind])
        number = self.field(16) + 1
        while True:
            if number > 0x0FFFFFFF:
                number = 1
            address = 0x80000000 | number
            try:
                with open(self.external(address), "xb"):
                    pass
            except FileExistsError:
                number += 1
                continue
            self.set_field(16, number)
            return address

    def free(self, address: int) -> None:
        if not address & 0x80000000:
            return
        if _file_type(address) == EXTERNAL:
            with suppress(OSError):
                os.remove(self.external(address))
            return
        file = self.block_file(_file_number(address))
        size = BLOCK_SIZES[_file_type(address)]
        file.write(BLOCK_HEADER_SIZE + _start(address) * size, b"\0" * (size * _blocks(address)))
        file.release(_start(address), _blocks(address))

    # entries and eviction lists
    def entry(self, address: int) -> _Entry:
        return _Entry(address, self.read(address, 256 * _blocks(address)))

    def key(self, entry: _Entry) -> bytes:
        if entry.long_key:
            return self.read(entry.long_key, entry.key_length)
        return bytes(entry.raw[96:96 + entry.key_length])

    def node(self, address: int) -> _Node:
        if address not in self.nodes:
            self.nodes[address] = _Node(address, self.read(address, 36))
        return self.nodes[address]

    def store_nodes(self) -> None:
        for node in self.nodes.values():
            self.write(node.address, node.pack())

    def lru(self, kind: str, list_id: int) -> int:
        return self.field({"sizes": 268, "heads": 288, "tails": 308}[kind] + 4 * list_id,
                          "<I" if kind != "sizes" else "<i")

    def set_lru(self, kind: str, list_id: int, value: int) -> None:
        self.set_field({"sizes": 268, "heads": 288, "tails": 308}[kind] + 4 * list_id, value,
                       "<I" if kind != "sizes" else "<i")

    def insert(self, node: _Node, list_id: int, modified: bool = True) -> None:
        """Rankings::Insert: at the head of the list."""
        head = self.lru("heads", list_id)
        if head:
            self.node(head).prev = node.address
        node.next = head
        node.prev = node.address
        self.set_lru("heads", list_id, node.address)
        tail = self.lru("tails", list_id)
        if not tail or tail == node.address:
            self.set_lru("tails", list_id, node.address)
            node.next = node.address
        node.last_used = chrome_time()
        if modified:
            node.last_modified = node.last_used
        self.set_lru("sizes", list_id, self.lru("sizes", list_id) + 1)

    def remove(self, node: _Node, list_id: int) -> None:
        """Rankings::Remove."""
        if not node.next or not node.prev:
            return
        following, previous = self.node(node.next), self.node(node.prev)
        previous.next = following.address
        following.prev = previous.address
        head, tail = self.lru("heads", list_id), self.lru("tails", list_id)
        if node.address in (head, tail):
            if head == tail:
                self.set_lru("heads", list_id, 0)
                self.set_lru("tails", list_id, 0)
            elif node.address == head:
                self.set_lru("heads", list_id, following.address)
                following.prev = following.address
            else:
                self.set_lru("tails", list_id, previous.address)
                previous.next = previous.address
        node.next = node.prev = 0
        self.set_lru("sizes", list_id, max(0, self.lru("sizes", list_id) - 1))

    def find(self, key: bytes) -> Tuple[Optional[_Entry], Optional[_Entry]]:
        """The entry for key and the one before it in its bucket."""
        entry_hash = persistent_hash(key)
        address = self.table(self.bucket(entry_hash))
        parent = None
        seen = 0
        while address and seen < 10000:
            entry = self.entry(address)
            if not entry.valid():
                return None, None
            if entry.hash == entry_hash and entry.key_length == len(key) and self.key(entry) == key:
                return entry, parent
            parent, address = entry, entry.next
            seen += 1
        return None, None

    def close(self) -> None:
        try:
            if self.write_mode:
                self.store_nodes()
                if self.header_dirty:
                    self.index.seek(0)
                    self.index.write(self.header)
        finally:
            for file in self.files.values():
                file.close()
            self.index.close()


class BlockfileCache:
    """Chrome's block-file cache (Windows)."""

    format = "blockfile"

    def __init__(self, directory: str):
        self.directory = directory
        self._lock = threading.RLock()

    @staticmethod
    def detect(directory: str) -> bool:
        index = os.path.join(directory, "index")
        try:
            with open(index, "rb") as file:
                return struct.unpack("<I", file.read(4))[0] == INDEX_MAGIC
        except PermissionError:
            # Chrome on Windows opens the files of its cache for itself alone
            return os.path.exists(os.path.join(directory, "data_0"))
        except (OSError, struct.error):
            return False

    @classmethod
    def create(cls, directory: str) -> "BlockfileCache":
        """A new empty cache, as BackendImpl::CreateBackingStore and BlockFiles::Init make it."""
        os.makedirs(directory, exist_ok=True)
        header = bytearray(INDEX_HEADER_SIZE)
        struct.pack_into("<II", header, 0, INDEX_MAGIC, INDEX_VERSION)
        struct.pack_into("<i", header, 28, BASE_TABLE_LEN)
        struct.pack_into("<Q", header, 40, chrome_time())
        for number, file_type in enumerate((RANKINGS, BLOCK_256, BLOCK_1K, BLOCK_4K)):
            path = os.path.join(directory, f"data_{number}")
            if not os.path.exists(path):
                _new_block_file(path, number, file_type)
        with open(os.path.join(directory, "index"), "xb") as file:
            file.write(header + b"\0" * (4 * BASE_TABLE_LEN))
        return cls(directory)

    @contextmanager
    def _open(self, write: bool) -> Iterator[_Operation]:
        with self._lock:
            operation = _Operation(self.directory, write)
            try:
                yield operation
            finally:
                operation.close()

    def writable(self) -> bool:
        """Whether no Chrome has the cache open (Chrome opens its files for exclusive writing on
        Windows, and flags the index while it runs)."""
        try:
            with open(os.path.join(self.directory, "index"), "r+b") as file:
                crash = struct.unpack_from("<i", file.read(36), 32)[0]
        except OSError:
            return False
        return sys.platform == "win32" or not crash

    def __len__(self) -> int:
        try:
            with self._open(False) as operation:
                return max(0, operation.field(8))
        except (OSError, ValueError):
            return 0  # in use by Chrome

    @property
    def size(self) -> int:
        try:
            with self._open(False) as operation:
                return max(0, operation.field(48, "<q"))
        except (OSError, ValueError):
            return 0

    def get(self, key: str, touch: bool = True) -> Optional[StoredResponse]:
        """The entry for key. Opening it counts as a use, as in Chrome (touch, when no Chrome has
        the cache open): its reuse count goes up and it goes to the head of its eviction list."""
        try:
            with self._open(touch and self.writable()) as operation:
                entry, _ = operation.find(key.encode())
                if entry is None or entry.state != ENTRY_NORMAL or entry.flags & PARENT_ENTRY:
                    return None
                info = operation.read(entry.data_addr[0], entry.data_size[0])
                body = operation.read(entry.data_addr[1], entry.data_size[1])
                if operation.write_mode and entry.rankings_node:
                    self._use(operation, entry)
            if len(body) != entry.data_size[1]:
                return None
            return StoredResponse.from_streams(key, info, body)
        except (OSError, ValueError, struct.error):
            return None  # being written by Chrome, or not a response

    @staticmethod
    def _use(operation: _Operation, entry: _Entry) -> None:
        """Eviction::OnOpenEntryV2 (one more use: the list of entries used once, then of those
        used often, from the tenth) and Eviction::UpdateRank (the head of its list, last_used now)."""
        before = _list_for(entry.reuse_count, entry.state)
        if entry.reuse_count < 0x7FFFFFFF:
            entry.reuse_count += 1
            operation.write(entry.address, entry.pack())
        node = operation.node(entry.rankings_node)
        operation.remove(node, before)
        operation.insert(node, _list_for(entry.reuse_count, entry.state), modified=False)

    def put(self, response: StoredResponse) -> None:
        key = response.key.encode()
        streams = [response.response_info(), response.body]
        with self._open(True) as operation:
            self._delete(operation, key)
            entry_hash = persistent_hash(key)
            address = operation.allocate(BLOCK_256, _entry_blocks(len(key)))
            node = _Node(operation.allocate(RANKINGS, 1))
            operation.nodes[node.address] = node
            entry = _Entry(address, b"\0" * (256 * _blocks(address)))
            entry.hash, entry.rankings_node, entry.state = entry_hash, node.address, ENTRY_NORMAL
            entry.creation_time, entry.key_length = chrome_time(), len(key)
            if len(key) > MAX_INTERNAL_KEY:
                entry.long_key = operation.allocate_data(len(key) + 1)
                operation.write(entry.long_key, key + b"\0")
            else:
                entry.raw[96:96 + len(key) + 1] = key + b"\0"
            for index, data in enumerate(streams):
                if data:
                    entry.data_addr[index] = operation.allocate_data(len(data))
                    entry.data_size[index] = len(data)
                    operation.write(entry.data_addr[index], data)
            node.contents = address
            operation.write(address, entry.pack())
            operation.set_field(8, operation.field(8) + 1)
            operation.set_field(48, operation.field(48, "<q") + len(key) + sum(map(len, streams)), "<q")
            # linked last in its bucket (BackendImpl::CreateEntryImpl), then at the head of the
            # list of entries not used again (Eviction::OnCreateEntryV2)
            bucket = operation.bucket(entry_hash)
            last = operation.table(bucket)
            if not last:
                operation.set_table(bucket, address)
            else:
                parent = operation.entry(last)
                while parent.next:
                    parent = operation.entry(parent.next)
                parent.next = address
                operation.write(parent.address, parent.pack())
            operation.insert(node, NO_USE)

    def _delete(self, operation: _Operation, key: bytes) -> bool:
        entry, parent = operation.find(key)
        if entry is None:
            return False
        if parent is None:
            operation.set_table(operation.bucket(entry.hash), entry.next)
        else:
            parent.next = entry.next
            operation.write(parent.address, parent.pack())
        if entry.rankings_node:
            node = operation.node(entry.rankings_node)
            operation.remove(node, _list_for(entry.reuse_count, entry.state))
            operation.write(node.address, node.pack())
            operation.nodes.pop(node.address, None)
            operation.free(node.address)
        for index in range(4):
            operation.free(entry.data_addr[index])
        operation.free(entry.long_key)
        operation.free(entry.address)
        operation.set_field(8, max(0, operation.field(8) - 1))
        size = entry.key_length + sum(max(0, size) for size in entry.data_size)
        operation.set_field(48, max(0, operation.field(48, "<q") - size), "<q")
        return True

    def delete(self, key: str) -> bool:
        with self._open(True) as operation:
            return self._delete(operation, key.encode())

    def trim(self, target: int) -> int:
        """Evict entries until the cache holds at most target bytes, the least recently used
        first (the oldest tail of the eviction lists); the number evicted."""
        evicted = 0
        with self._open(True) as operation:
            while operation.field(48, "<q") > target:
                tails = [operation.lru("tails", list_id) for list_id in (NO_USE, LOW_USE, HIGH_USE)]
                nodes = [operation.node(tail) for tail in tails if tail]
                if not nodes:
                    break
                oldest = min(nodes, key=lambda node: node.last_used)
                entry = operation.entry(oldest.contents)
                if not entry.valid() or not self._delete(operation, operation.key(entry)):
                    break
                evicted += 1
        return evicted

    def keys(self) -> List[str]:
        found: List[str] = []
        try:
            operation_context = self._open(False)
            operation = operation_context.__enter__()
        except (OSError, ValueError):
            return found  # in use by Chrome
        try:
            for bucket in range(operation.table_len):
                address = operation.table(bucket)
                while address:
                    entry = operation.entry(address)
                    if not entry.valid():
                        break
                    if entry.state == ENTRY_NORMAL:
                        found.append(operation.key(entry).decode("latin-1"))
                    address = entry.next
        finally:
            operation_context.__exit__(None, None, None)
        return found

    def clear(self) -> None:
        """Empty the cache: its files removed and made again (as Chrome when it resets a cache)."""
        with self._lock:
            for name in os.listdir(self.directory):
                if name == "index" or name.startswith(("data_", "f_")):
                    os.remove(os.path.join(self.directory, name))
            self.create(self.directory)


# --- the simple cache ----------------------------------------------------------------------------

SIMPLE_INITIAL_MAGIC = 0xFCFB6D1BA7725C30
SIMPLE_FINAL_MAGIC = 0xF4FA6F45970D41D8
SIMPLE_ENTRY_VERSION = 5
SIMPLE_VERSION = 9
SIMPLE_FAKE_INDEX = struct.Struct("<QIIII")  # FakeIndexData (24 bytes)
SIMPLE_HEADER = struct.Struct("<QIIII")  # SimpleFileHeader (24 bytes)
SIMPLE_EOF = struct.Struct("<QIIII")  # SimpleFileEOF (24 bytes)
EOF_HAS_CRC32 = 1
EOF_HAS_KEY_SHA256 = 2


def _simple_name(key: bytes) -> str:
    """simple_util::GetEntryHashKey: the first 8 bytes of the key's SHA-1, little endian."""
    return "%016x" % int.from_bytes(hashlib.sha1(key).digest()[:8], "little")


class SimpleCache:
    """Chrome's simple cache (Linux, macOS, Android): one file per entry."""

    format = "simple"

    def __init__(self, directory: str):
        self.directory = directory
        self._lock = threading.RLock()

    @staticmethod
    def detect(directory: str) -> bool:
        try:
            with open(os.path.join(directory, "index"), "rb") as file:
                return struct.unpack("<Q", file.read(8))[0] == SIMPLE_INITIAL_MAGIC
        except (OSError, struct.error):
            return os.path.isdir(os.path.join(directory, "index-dir"))

    @classmethod
    def create(cls, directory: str) -> "SimpleCache":
        """A new empty cache: its "fake index" (FakeIndexData, as WriteFakeIndexFile), Chrome
        makes the rest."""
        os.makedirs(directory, exist_ok=True)
        with suppress(FileExistsError), open(os.path.join(directory, "index"), "xb") as file:
            file.write(SIMPLE_FAKE_INDEX.pack(SIMPLE_INITIAL_MAGIC, SIMPLE_VERSION, 0, 0, 0))
        return cls(directory)

    def writable(self) -> bool:
        """Whether the profile is not open in a Chrome: its SingletonLock (a link Chrome keeps
        while it runs, on Linux and macOS) or its lockfile (held open by Chrome on Windows), a
        few levels above the cache."""
        directory = os.path.abspath(self.directory)
        for _ in range(4):
            directory = os.path.dirname(directory)
            if os.path.lexists(os.path.join(directory, "SingletonLock")):
                return False
            lockfile = os.path.join(directory, "lockfile")
            if os.path.exists(lockfile):
                try:
                    os.rename(lockfile, lockfile)  # refused while Chrome holds it
                except OSError:
                    return False
        return True

    def _path(self, key: bytes, file_index: int = 0) -> str:
        return os.path.join(self.directory, f"{_simple_name(key)}_{file_index}")

    def _files(self) -> List[str]:
        return [name for name in os.listdir(self.directory) if len(name) == 18 and name.endswith("_0")]

    def __len__(self) -> int:
        return len(self._files())

    @property
    def size(self) -> int:
        return sum(os.path.getsize(os.path.join(self.directory, name)) for name in self._files())

    def _read(self, path: str, key: Optional[bytes]) -> Optional[Tuple[bytes, bytes, bytes]]:
        with open(path, "rb") as file:
            data = file.read()
        if len(data) < SIMPLE_HEADER.size + 2 * SIMPLE_EOF.size:
            return None
        magic, version, key_length, key_hash, _ = SIMPLE_HEADER.unpack_from(data, 0)
        if magic != SIMPLE_INITIAL_MAGIC or version != SIMPLE_ENTRY_VERSION:
            return None
        stored_key = data[SIMPLE_HEADER.size:SIMPLE_HEADER.size + key_length]
        if (key is not None and stored_key != key) or persistent_hash(stored_key) != key_hash:
            return None
        final, flags, crc, stream0_size, _ = SIMPLE_EOF.unpack_from(data, len(data) - SIMPLE_EOF.size)
        if final != SIMPLE_FINAL_MAGIC:
            return None
        extra = 32 if flags & EOF_HAS_KEY_SHA256 else 0
        stream0_end = len(data) - SIMPLE_EOF.size - extra
        stream0 = data[stream0_end - stream0_size:stream0_end]
        if flags & EOF_HAS_CRC32 and zlib.crc32(stream0) != crc:
            return None
        start = SIMPLE_HEADER.size + key_length
        eof1 = stream0_end - stream0_size - SIMPLE_EOF.size
        if eof1 < start:
            return None
        final, flags, crc, _, _ = SIMPLE_EOF.unpack_from(data, eof1)
        stream1 = data[start:eof1]
        if final != SIMPLE_FINAL_MAGIC or (flags & EOF_HAS_CRC32 and zlib.crc32(stream1) != crc):
            return None
        return stored_key, stream0, stream1

    def get(self, key: str, touch: bool = True) -> Optional[StoredResponse]:
        """The entry for key. Opening it counts as a use (touch, when no Chrome has the profile
        open): the times of its file, from which Chrome's index takes its last use when rebuilt."""
        raw = key.encode()
        try:
            path = self._path(raw)
            found = self._read(path, raw)
            if not found:
                return None
            if touch and self.writable():
                with self._lock:
                    os.utime(path)
                    self._forget_index()
            return StoredResponse.from_streams(key, found[1], found[2])
        except (OSError, ValueError, struct.error):
            return None

    def _forget_index(self) -> None:
        # Chrome rebuilds its index from the entry files when the index is missing.
        with suppress(OSError):
            os.remove(os.path.join(self.directory, "index-dir", "the-real-index"))

    def put(self, response: StoredResponse) -> None:
        key = response.key.encode()
        info, body = response.response_info(), response.body
        data = bytearray(SIMPLE_HEADER.pack(SIMPLE_INITIAL_MAGIC, SIMPLE_ENTRY_VERSION, len(key),
                                            persistent_hash(key), 0))
        data += key + body
        data += SIMPLE_EOF.pack(SIMPLE_FINAL_MAGIC, EOF_HAS_CRC32, zlib.crc32(body), 0, 0)
        data += info + hashlib.sha256(key).digest()
        data += SIMPLE_EOF.pack(SIMPLE_FINAL_MAGIC, EOF_HAS_CRC32 | EOF_HAS_KEY_SHA256, zlib.crc32(info), len(info), 0)
        with self._lock:
            path = self._path(key)
            temporary = os.path.join(self.directory, f".stealthwright-{os.getpid()}-{threading.get_ident()}")
            with open(temporary, "wb") as file:
                file.write(data)
            for index in (1, "s"):
                with suppress(OSError):
                    os.remove(f"{path[:-2]}_{index}")
            os.replace(temporary, path)
            self._forget_index()

    def trim(self, target: int) -> int:
        """Evict entries until their files hold at most target bytes, the least recently used
        first: by modification time, which get() sets on use (any read of a file may move its
        access time, so it says nothing here); the number evicted."""
        with self._lock:
            files = []
            for name in self._files():
                with suppress(OSError):
                    info = os.stat(os.path.join(self.directory, name))
                    files.append((info.st_mtime, info.st_size, name))
            total, evicted = sum(size for _, size, _ in files), 0
            for _, size, name in sorted(files):
                if total <= target:
                    break
                for suffix in ("0", "1", "s"):
                    with suppress(OSError):
                        os.remove(os.path.join(self.directory, f"{name[:-2]}_{suffix}"))
                total, evicted = total - size, evicted + 1
            if evicted:
                self._forget_index()
            return evicted

    def delete(self, key: str) -> bool:
        raw = key.encode()
        path = self._path(raw)
        with self._lock:
            try:
                if self._read(path, raw) is None:
                    return False
            except OSError:
                return False
            for suffix in ("0", "1", "s"):
                with suppress(OSError):
                    os.remove(f"{path[:-2]}_{suffix}")
            self._forget_index()
            return True

    def keys(self) -> List[str]:
        found = []
        for name in self._files():
            with suppress(OSError, ValueError, struct.error):
                entry = self._read(os.path.join(self.directory, name), None)
                if entry:
                    found.append(entry[0].decode("latin-1"))
        return found

    def clear(self) -> None:
        with self._lock:
            for name in os.listdir(self.directory):
                if len(name) >= 18 and name[16] == "_" or name.startswith("todelete_"):
                    with suppress(OSError):
                        os.remove(os.path.join(self.directory, name))
            self._forget_index()


def open_cache(directory: str, create_format: Optional[str] = None):
    """The cache in directory: the format found there, else a new one in the format Chrome uses
    on this system (block files on Windows, simple elsewhere) or create_format."""
    if BlockfileCache.detect(directory):
        return BlockfileCache(directory)
    if SimpleCache.detect(directory):
        return SimpleCache(directory)
    if os.path.isdir(directory) and any(not name.startswith(".") for name in os.listdir(directory)):
        raise ValueError(f"{directory} holds files that are not a Chrome cache")
    kind = create_format or ("blockfile" if sys.platform == "win32" else "simple")
    return (BlockfileCache if kind == "blockfile" else SimpleCache).create(directory)


def decode_body(body: bytes, encoding: Optional[str]) -> Optional[bytes]:
    """The body of an entry Chrome wrote (still encoded), decoded; None if it cannot be."""
    codings = [coding.strip().lower() for coding in (encoding or "").split(",") if coding.strip()]
    for coding in reversed(codings):
        if coding in ("identity",):
            continue
        if coding in ("gzip", "x-gzip"):
            body = zlib.decompress(body, 16 + zlib.MAX_WBITS)
        elif coding == "deflate":
            try:
                body = zlib.decompress(body)
            except zlib.error:
                body = zlib.decompress(body, -zlib.MAX_WBITS)
        elif coding == "br":
            try:
                import brotli  # type: ignore[import-not-found]
            except ImportError:
                try:
                    import brotlicffi as brotli  # type: ignore[import-not-found,no-redef]
                except ImportError:
                    return None
            body = brotli.decompress(body)
        elif coding == "zstd":
            try:
                from compression import zstd  # type: ignore[import-not-found]
                body = zstd.decompress(body)
            except ImportError:
                try:
                    import zstandard  # type: ignore[import-not-found]
                except ImportError:
                    return None
                body = zstandard.ZstdDecompressor().decompressobj().decompress(body)
        else:
            return None
    return body
