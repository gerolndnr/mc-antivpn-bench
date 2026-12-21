"""A small reader for MaxMind DB files, standard library only.

ProxyShield 3.2.0 downloads PaperStream Intel as a MaxMind DB file (detection.intel) and refuses addresses from it
before any service is asked. The circularity table (bench.heavy.circularity) needs to know which dataset addresses
that file lists; this reads it the way the format is specified (https://maxmind.github.io/MaxMind-DB/): the binary
search tree first, then the data section. Lookups only, no writing, no caching of decoded values.
"""
import ipaddress
import struct

METADATA_MARKER = b'\xab\xcd\xefMaxMind.com'
SEPARATOR = 16  # zero bytes between the search tree and the data section


class InvalidDatabase(ValueError):
    pass


class Reader:
    def __init__(self, data):
        self.buf = bytes(data)
        at = self.buf.rfind(METADATA_MARKER)
        if at < 0:
            raise InvalidDatabase('no MaxMind DB metadata marker')
        start = at + len(METADATA_MARKER)
        self.metadata, _ = self._decode(start, start)
        if not isinstance(self.metadata, dict):
            raise InvalidDatabase('metadata is not a map')
        try:
            self.node_count = int(self.metadata['node_count'])
            self.record_size = int(self.metadata['record_size'])
            self.ip_version = int(self.metadata['ip_version'])
        except (KeyError, TypeError, ValueError) as error:
            raise InvalidDatabase(f'metadata incomplete: {error}') from None
        if self.record_size not in (24, 28, 32):
            raise InvalidDatabase(f'unsupported record size {self.record_size}')
        self.node_bytes = self.record_size * 2 // 8
        self.data_start = self.node_count * self.node_bytes + SEPARATOR
        if self.data_start > at:
            raise InvalidDatabase('search tree is longer than the file')
        # In an IPv6 tree, IPv4 addresses live under ::/96.
        self.ipv4_start = 0
        if self.ip_version == 6:
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._record(node, 0)
            self.ipv4_start = node

    def build_epoch(self):
        return self.metadata.get('build_epoch')

    # -------------------------------------------------------------- search tree
    def _record(self, node, bit):
        offset = node * self.node_bytes
        buf = self.buf
        if self.record_size == 24:
            at = offset + 3 * bit
            return (buf[at] << 16) | (buf[at + 1] << 8) | buf[at + 2]
        if self.record_size == 28:
            middle = buf[offset + 3]
            if bit == 0:
                return ((middle & 0xF0) << 20) | (buf[offset] << 16) | (buf[offset + 1] << 8) | buf[offset + 2]
            return ((middle & 0x0F) << 24) | (buf[offset + 4] << 16) | (buf[offset + 5] << 8) | buf[offset + 6]
        return struct.unpack_from('>I', buf, offset + 4 * bit)[0]

    def get(self, ip):
        """The record stored for `ip` (str or ipaddress object), or None."""
        address = ipaddress.ip_address(ip) if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ip
        if address.version == 6 and self.ip_version == 4:
            return None
        packed = address.packed
        node = self.ipv4_start if address.version == 4 else 0
        bits = len(packed) * 8
        i = 0
        while i < bits and node < self.node_count:
            bit = (packed[i >> 3] >> (7 - (i & 7))) & 1
            node = self._record(node, bit)
            i += 1
        if node == self.node_count:
            return None
        if node < self.node_count:
            raise InvalidDatabase('search tree ended inside the tree')
        offset = self.data_start + (node - self.node_count - SEPARATOR)
        value, _ = self._decode(offset, self.data_start)
        return value

    # -------------------------------------------------------------- data section
    def _decode(self, offset, base):
        """(value, next offset). `base` is where pointers count from: the data section, or the metadata."""
        buf = self.buf
        control = buf[offset]
        offset += 1
        kind = control >> 5
        if kind == 1:  # pointer
            size = (control >> 3) & 0x3
            value = control & 0x7
            if size == 0:
                pointer = (value << 8) | buf[offset]
            elif size == 1:
                pointer = ((value << 16) | int.from_bytes(buf[offset:offset + 2], 'big')) + 2048
            elif size == 2:
                pointer = ((value << 24) | int.from_bytes(buf[offset:offset + 3], 'big')) + 526336
            else:
                pointer = int.from_bytes(buf[offset:offset + 4], 'big')
            target, _ = self._decode(base + pointer, base)
            return target, offset + size + 1
        if kind == 0:  # extended type
            kind = 7 + buf[offset]
            offset += 1
        size = control & 0x1f
        if size >= 29:
            extra = size - 28
            raw = int.from_bytes(buf[offset:offset + extra], 'big')
            size = (29, 285, 65821)[extra - 1] + raw
            offset += extra
        if kind == 2:  # UTF-8 string
            return buf[offset:offset + size].decode('utf-8', 'replace'), offset + size
        if kind == 3:  # double
            return struct.unpack_from('>d', buf, offset)[0], offset + 8
        if kind == 4:  # bytes
            return bytes(buf[offset:offset + size]), offset + size
        if kind in (5, 6, 9, 10):  # unsigned integers
            return int.from_bytes(buf[offset:offset + size], 'big'), offset + size
        if kind == 7:  # map
            out = {}
            for _ in range(size):
                key, offset = self._decode(offset, base)
                out[key], offset = self._decode(offset, base)
            return out, offset
        if kind == 8:  # int32
            raw = int.from_bytes(buf[offset:offset + size], 'big')
            if size == 4 and raw >= 1 << 31:
                raw -= 1 << 32
            return raw, offset + size
        if kind == 11:  # array
            out = []
            for _ in range(size):
                value, offset = self._decode(offset, base)
                out.append(value)
            return out, offset
        if kind == 14:  # boolean: the value is the size
            return bool(size), offset
        if kind == 15:  # float
            return struct.unpack_from('>f', buf, offset)[0], offset + 4
        raise InvalidDatabase(f'unsupported data type {kind} at offset {offset - 1}')


def write(networks, ip_version=6, record_size=24, metadata=None):
    """A MaxMind DB file holding `networks` ({'1.2.3.0/24': {...}, ...}); for tests. Values: dict, list, str, bool,
    int (stored as uint32, or int32 when negative) and float (double)."""
    root = [None, None]
    for cidr, value in networks.items():
        network = ipaddress.ip_network(cidr, strict=False)
        bits = format(int(network.network_address), f'0{network.max_prefixlen}b')[:network.prefixlen]
        if ip_version == 6 and network.version == 4:
            bits = '0' * 96 + bits
        node = root
        for bit in bits[:-1]:
            child = node[int(bit)]
            if not isinstance(child, list):
                node[int(bit)] = child = [child, child]
            node = child
        node[int(bits[-1])] = ('value', value)
    nodes = []

    def number(node):
        index = len(nodes)
        nodes.append(node)
        return index

    def walk(node):
        own = number(node)
        for side in (0, 1):
            child = node[side]
            if isinstance(child, list):
                walk(child)
        return own

    walk(root)
    index = {id(n): i for i, n in enumerate(nodes)}
    data, values = bytearray(), {}

    def encode(value):
        if isinstance(value, bool):
            return _control(14, int(value))
        if isinstance(value, dict):
            out = _control(7, len(value))
            for key, item in value.items():
                out += encode(str(key)) + encode(item)
            return out
        if isinstance(value, list):
            out = _control(11, len(value))
            for item in value:
                out += encode(item)
            return out
        if isinstance(value, str):
            raw = value.encode('utf-8')
            return _control(2, len(raw)) + raw
        if isinstance(value, float):
            return _control(3, 8) + struct.pack('>d', value)
        if isinstance(value, int) and value < 0:
            return _control(8, 4) + struct.pack('>i', value)
        if isinstance(value, int):
            raw = value.to_bytes(4, 'big')
            return _control(6, 4) + raw
        raise TypeError(type(value).__name__)

    def pointer(leaf):
        key = repr(leaf[1])
        if key not in values:
            values[key] = len(data)
            data.extend(encode(leaf[1]))
        return len(nodes) + SEPARATOR + values[key]

    tree = bytearray()
    for node in nodes:
        records = []
        for side in (0, 1):
            child = node[side]
            records.append(index[id(child)] if isinstance(child, list) else pointer(child) if child else len(nodes))
        if record_size == 24:
            tree += records[0].to_bytes(3, 'big') + records[1].to_bytes(3, 'big')
        elif record_size == 28:
            tree += (records[0] & 0xFFFFFF).to_bytes(3, 'big') + bytes([((records[0] >> 20) & 0xF0) | ((records[1] >> 24) & 0x0F)]) \
                + (records[1] & 0xFFFFFF).to_bytes(3, 'big')
        else:
            tree += records[0].to_bytes(4, 'big') + records[1].to_bytes(4, 'big')
    meta = dict(node_count=len(nodes), record_size=record_size, ip_version=ip_version, database_type='test',
                binary_format_major_version=2, binary_format_minor_version=0, build_epoch=0)
    meta.update(metadata or {})
    return bytes(tree) + bytes(SEPARATOR) + bytes(data) + METADATA_MARKER + encode(meta)


def _control(kind, size):
    if kind > 7:
        head, extended = 0, bytes([kind - 7])
    else:
        head, extended = kind << 5, b''
    if size < 29:
        return bytes([head | size]) + extended
    if size < 285:
        return bytes([head | 29]) + extended + bytes([size - 29])
    if size < 65821:
        return bytes([head | 30]) + extended + (size - 285).to_bytes(2, 'big')
    return bytes([head | 31]) + extended + (size - 65821).to_bytes(3, 'big')
