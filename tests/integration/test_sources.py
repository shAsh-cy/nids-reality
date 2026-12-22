import io
import shutil
import struct
import zipfile

import pytest

from nids_reality.adapters.exporters.capture_repair import RepairingExporter, repair
from nids_reality.adapters.exporters.nfstream_exporter import NFStreamExporter, NFStreamSettings
from nids_reality.adapters.sources import hashed_file_source, zip_member_source
from nids_reality.adapters.sources.hashed_file_source import HashedFileSource
from nids_reality.adapters.sources.header_only import write_header_only
from nids_reality.adapters.sources.local_source import LocalDirectorySource
from nids_reality.adapters.sources.zip_member_source import ZipMemberSource, _belongs
from nids_reality.domain.capture import Capture
from nids_reality.domain.errors import DomainError, IntegrityError

needs_tools = pytest.mark.skipif(not shutil.which("editcap"), reason="editcap is not installed")


def udp_packet(size, reverse=False):
    ends = (b"\x0a\0\0\x01", b"\x0a\0\0\x02")
    ports = (4000, 53)
    if reverse:
        ends, ports = ends[::-1], ports[::-1]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 28 + size, 1, 0, 64, 17, 0) + b"".join(ends)
    return b"\0" * 12 + b"\x08\0" + ip + struct.pack("!HHHH", *ports, 8 + size, 0) + b"A" * size


def pcap_bytes(sizes=(1200, 900, 10)):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, size in enumerate(sizes):
        packet = udp_packet(size, reverse=i % 2 == 1)
        out += struct.pack("<IIII", 1500000000 + i, 0, len(packet), len(packet)) + packet
    return out


@needs_tools
def test_header_only_capture_gives_identical_flows(tmp_path):
    full = tmp_path / "full.pcap"
    full.write_bytes(pcap_bytes())
    short = write_header_only([full.read_bytes()], tmp_path / "short.pcap")
    assert short.stat().st_size < full.stat().st_size / 3
    exporter = NFStreamExporter(NFStreamSettings(), meters=1)
    capture = Capture("toy", "2017-07-14", "x", "x")
    a, b = (exporter.export(capture, p).frame for p in (full, short))
    assert a.equals(b)
    assert a["src2dst_bytes"].tolist() == [1210]
    assert a["dst2src_bytes"].tolist() == [900]


def test_repair_restores_lengths_and_drops_repeats(tmp_path):
    """Regression: NFStream silently drops packets whose IPv4 length is zero."""
    packet = bytearray(udp_packet(1200))
    packet[16:18] = b"\0\0"
    record = struct.pack("<IIII", 1500000000, 7, len(packet), len(packet)) + bytes(packet)
    late = struct.pack("<IIII", 1500000001, 7, len(packet), len(packet)) + bytes(packet)
    source = tmp_path / "s.pcap"
    source.write_bytes(pcap_bytes()[:24] + record + record + late)
    stats = repair(source, tmp_path / "t.pcap")
    assert (stats.packets, stats.duplicates, stats.restored) == (3, 1, 2)
    capture, inner = Capture("toy", "1", "x", "x"), NFStreamExporter(NFStreamSettings(), meters=1)
    assert len(inner.export(capture, source)) == 0
    flows = RepairingExporter(inner).export(capture, source).frame
    assert flows["src2dst_bytes"].tolist() == [2400]
    assert not (tmp_path / "s.repaired").exists()


@needs_tools
def test_out_of_order_packets_are_sorted(tmp_path):
    data = pcap_bytes()
    head, body = data[:24], data[24:]
    cut = 16 + len(udp_packet(1200))
    target = write_header_only([head + body[cut:] + body[:cut]], tmp_path / "o.pcap")
    stamp = struct.unpack("<I", target.read_bytes()[24:28])[0]
    assert stamp == 1500000000


@needs_tools
def test_hash_mismatch_leaves_no_file(tmp_path, monkeypatch):
    data = pcap_bytes()
    monkeypatch.setattr(hashed_file_source, "content_length", lambda url: len(data))
    monkeypatch.setattr(hashed_file_source, "stream", lambda *a: iter([data]))
    capture = Capture("toy", "1", "x.pcap", "https://x", "bad")
    with pytest.raises(IntegrityError):
        HashedFileSource([capture], tmp_path).fetch(capture)
    assert not list(tmp_path.glob("*.pcap"))


@needs_tools
def test_zip_member_is_read_without_downloading_the_archive(tmp_path, monkeypatch):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("pcap/other-10.0.0.1", b"x")
        archive.writestr("pcap/cap-10.0.0.12", pcap_bytes())
    blob = buffer.getvalue()

    def ranged(url, start, size):
        yield blob[start : start + size]

    info = zipfile.ZipFile(buffer).getinfo("pcap/cap-10.0.0.12")
    monkeypatch.setattr(zip_member_source, "directory", lambda url: {info.filename: info})
    monkeypatch.setattr(zip_member_source, "stream", ranged)
    source = ZipMemberSource("toy", {"d1": ("u", ["10.0.0.12"])}, tmp_path)
    (capture,) = source.captures()
    assert source.fetch(capture).stat().st_size > 100
    info.CRC ^= 1
    with pytest.raises(IntegrityError):
        list(zip_member_source.inflate_member("u", info))
    with pytest.raises(DomainError):
        ZipMemberSource("toy", {"d1": ("u", ["9.9.9.9"])}, tmp_path).captures()


@needs_tools
def test_corrupt_capture_reports_the_reason(tmp_path):
    bad = pcap_bytes()[:24] + struct.pack("<IIII", 0, 0, 2**32 - 9, 2**32 - 9)
    with pytest.raises(RuntimeError, match="bigger than maximum"):
        write_header_only([bad, *[b"0" * (1 << 20)] * 4], tmp_path / "bad.pcap")
    assert not (tmp_path / "bad.pcap").exists()


def test_skipped_members_are_not_offered(tmp_path, monkeypatch):
    members = {"cap-10.0.0.1 part 1": None, "cap-10.0.0.1 part 2": None}
    monkeypatch.setattr(zip_member_source, "directory", lambda url: members)
    archives = {"d1": ("u", ["10.0.0.1"])}
    source = ZipMemberSource("toy", archives, tmp_path, {("d1", "cap-10.0.0.1 part 1")})
    assert [c.name for c in source.captures()] == ["cap-10.0.0.1 part 2"]


def test_host_matching_does_not_confuse_prefixes():
    assert _belongs("pcap/cap-172.31.69.2 part1", "172.31.69.2")
    assert not _belongs("pcap/cap-172.31.69.28", "172.31.69.2")
    assert not _belongs("pcap/cap-172.31.69.2 - Shortcut.lnk", "172.31.69.2")


def test_local_source(tmp_path):
    (tmp_path / "2026-12-23__run1.pcap").write_bytes(b"")
    (capture,) = LocalDirectorySource("lab", tmp_path).captures()
    assert (capture.day, capture.name) == ("2026-12-23", "run1")
