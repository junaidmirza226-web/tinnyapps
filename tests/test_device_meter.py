"""
Unit tests for core/device_meter.py and fail-safe watchdog auto-restore.
"""

import os
import sys
import struct
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.device_meter import (
    DeviceMeter,
    build_arp_packet,
    ip_to_bytes,
    mac_to_bytes,
    prepare_forwarded_frame,
    _is_virtual_desc,
)
from core.device_bandwidth import DeviceBandwidthMeter


class TestDeviceMeter(unittest.TestCase):

    def test_mac_and_ip_conversion(self):
        mac = "30:fb:b8:41:e1:9f"
        raw_mac = mac_to_bytes(mac)
        self.assertEqual(len(raw_mac), 6)
        self.assertEqual(raw_mac, bytes([0x30, 0xFB, 0xB8, 0x41, 0xE1, 0x9F]))

        # Malformed MAC degrades safely to 6 null bytes
        self.assertEqual(mac_to_bytes("invalid"), b"\x00" * 6)

        # IP conversion
        raw_ip = ip_to_bytes("192.168.100.1")
        self.assertEqual(len(raw_ip), 4)
        self.assertEqual(raw_ip, bytes([192, 168, 100, 1]))

        # Malformed IP degrades safely
        self.assertEqual(ip_to_bytes("bad.ip"), b"\x00" * 4)

    def test_build_arp_packet_rfc826_shape(self):
        """ARP frame must be exactly 42 bytes: 14 byte Ethernet header + 28 byte ARP."""
        s_mac = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
        s_ip = bytes([192, 168, 1, 1])
        t_mac = bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        t_ip = bytes([192, 168, 1, 50])

        pkt = build_arp_packet(op=2, sender_mac=s_mac, sender_ip=s_ip,
                               target_mac=t_mac, target_ip=t_ip)

        self.assertEqual(len(pkt), 42)
        # Ethernet Header
        dst_mac, src_mac, eth_type = struct.unpack_from("!6s6sH", pkt, 0)
        self.assertEqual(dst_mac, t_mac)
        self.assertEqual(src_mac, s_mac)
        self.assertEqual(eth_type, 0x0806)  # ARP EtherType

        # ARP Header
        hw_type, proto_type, hw_len, proto_len, op = struct.unpack_from("!HHBBH", pkt, 14)
        self.assertEqual(hw_type, 1)        # Ethernet
        self.assertEqual(proto_type, 0x0800) # IPv4
        self.assertEqual(hw_len, 6)
        self.assertEqual(proto_len, 4)
        self.assertEqual(op, 2)             # ARP Reply

    def test_single_device_start_stop_lifecycle(self):
        meter = DeviceMeter()
        self.assertEqual(meter.status()["state"], "stopped")

        # Missing parameters error handling
        res = meter.start("", "", "", "")
        self.assertEqual(res["state"], "error")

        # Start on single test target device
        res = meter.start(
            target_ip="192.168.100.25",
            target_mac="aa:bb:cc:dd:ee:ff",
            gateway_ip="192.168.100.1",
            gateway_mac="30:fb:b8:41:e1:9f"
        )
        self.assertEqual(res["state"], "running")
        self.assertEqual(res["target_ip"], "192.168.100.25")

        # Record traffic and sample
        meter.record_bytes("192.168.100.25", dl_bytes=250000, ul_bytes=50000)
        sample = meter.sample("192.168.100.25")
        self.assertIsNotNone(sample)
        self.assertEqual(sample["source"], "device_meter")
        self.assertEqual(sample["confidence"], "measured")
        self.assertGreater(sample["dl_bps"], 0)

        # Sampling another IP returns None (single-device isolation)
        self.assertIsNone(meter.sample("192.168.100.99"))

        # Stop triggers restore burst and sets state to stopped
        stop_res = meter.stop()
        self.assertEqual(stop_res["state"], "stopped")
        self.assertIsNone(meter.sample("192.168.100.25"))

    def test_bandwidth_meter_integration(self):
        """DeviceBandwidthMeter.sample() must seamlessly merge active meter mode data."""
        b_meter = DeviceBandwidthMeter()
        from core.device_meter import get_device_meter
        d_meter = get_device_meter()

        # Start meter mode on target IP
        d_meter.start(
            target_ip="192.168.100.77",
            target_mac="00:11:22:33:44:55",
            gateway_ip="192.168.100.1",
            gateway_mac="30:fb:b8:41:e1:9f"
        )
        d_meter.record_bytes("192.168.100.77", dl_bytes=1000000, ul_bytes=200000)

        merged = b_meter.sample(gateway_ip="192.168.100.1")
        self.assertIn("192.168.100.77", merged)
        self.assertEqual(merged["192.168.100.77"]["source"], "device_meter")
        self.assertEqual(merged["192.168.100.77"]["confidence"], "measured")

        # Cleanup
        d_meter.stop()
        self.assertEqual(d_meter.status()["state"], "stopped")

    def test_check_packet_helper_and_master_meter(self):
        """Validates packet helper detection dict shape and missing helper guard."""
        from core.device_meter import check_packet_helper
        helper = check_packet_helper()
        self.assertIn("installed", helper)
        self.assertIn("driver_name", helper)
        self.assertIn("download_url", helper)
        self.assertEqual(helper["driver_name"], "Npcap")

        meter = DeviceMeter()
        # When helper is not installed (like in this test environment), start_all guards safely
        if not helper["installed"]:
            res = meter.start_all(gateway_ip="192.168.100.1", gateway_mac="30:fb:b8:41:e1:9f")
            self.assertEqual(res["state"], "missing_helper")
            self.assertIn("not installed", res["message"])

    @staticmethod
    def _build_eth_ipv4(dst_mac: bytes, src_mac: bytes, src_ip: str, dst_ip: str, payload_len: int = 100) -> bytes:
        eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
        tot_len = 20 + payload_len
        ip_hdr = (
            struct.pack("!BBHHHBBH", 0x45, 0, tot_len, 1, 0, 64, 6, 0)
            + ip_to_bytes(src_ip)
            + ip_to_bytes(dst_ip)
        )
        return eth + ip_hdr + (b"X" * payload_len)

    def test_prepare_forwarded_frame_upload_download_and_loops(self):
        """Forwards upload/download frames cleanly while blocking loops, broadcasts, PC, and router noise."""
        pc_mac = mac_to_bytes("7c:b5:66:16:38:0d")
        gw_mac = mac_to_bytes("c8:3a:35:30:1c:28")
        ph_mac = mac_to_bytes("72:ad:08:ae:f5:d5")
        macs = {"192.168.0.103": "72:ad:08:ae:f5:d5"}
        tracked = {"192.168.0.103"}

        # 1. Phone upload to internet -> forwards to gateway with pc_mac as src
        ul_pkt = self._build_eth_ipv4(pc_mac, ph_mac, "192.168.0.103", "8.8.8.8", payload_len=120)
        res = prepare_forwarded_frame(
            ul_pkt, pc_mac, gw_mac, local_ip="192.168.0.104", gateway_ip="192.168.0.1",
            tracked_ips=tracked, device_macs=macs, meter_all=True,
        )
        self.assertIsNotNone(res)
        ip, dl, ul, fwd = res
        self.assertEqual((ip, dl, ul), ("192.168.0.103", 0, 140))
        self.assertEqual(fwd[0:6], gw_mac)
        self.assertEqual(fwd[6:12], pc_mac)
        self.assertEqual(fwd[12:], ul_pkt[12:])

        # 2. Internet download to phone -> forwards to phone MAC with pc_mac as src
        dl_pkt = self._build_eth_ipv4(pc_mac, gw_mac, "8.8.8.8", "192.168.0.103", payload_len=480)
        res_dl = prepare_forwarded_frame(
            dl_pkt, pc_mac, gw_mac, local_ip="192.168.0.104", gateway_ip="192.168.0.1",
            tracked_ips=tracked, device_macs=macs, meter_all=True,
        )
        self.assertIsNotNone(res_dl)
        ip2, dl2, ul2, fwd2 = res_dl
        self.assertEqual((ip2, dl2, ul2), ("192.168.0.103", 500, 0))
        self.assertEqual(fwd2[0:6], ph_mac)
        self.assertEqual(fwd2[6:12], pc_mac)

        # 3. Phone DNS request straight to Gateway (192.168.0.1) still forwards and bills the phone
        dns_pkt = self._build_eth_ipv4(pc_mac, ph_mac, "192.168.0.103", "192.168.0.1", payload_len=40)
        res_dns = prepare_forwarded_frame(
            dns_pkt, pc_mac, gw_mac, local_ip="192.168.0.104", gateway_ip="192.168.0.1",
            tracked_ips=tracked, device_macs=macs, meter_all=True,
        )
        self.assertIsNotNone(res_dns)
        self.assertEqual(res_dns[0], "192.168.0.103")
        self.assertEqual(res_dns[3][0:6], gw_mac)

        # 4. Self-originated / already-forwarded loop frame MUST be dropped
        loop_pkt = self._build_eth_ipv4(gw_mac, pc_mac, "192.168.0.103", "8.8.8.8")
        self.assertIsNone(
            prepare_forwarded_frame(loop_pkt, pc_mac, gw_mac, local_ip="192.168.0.104",
                                    gateway_ip="192.168.0.1", tracked_ips=tracked, device_macs=macs)
        )

        # 5. Multicast / broadcast & This PC traffic MUST be ignored
        mcast = self._build_eth_ipv4(pc_mac, ph_mac, "192.168.0.103", "224.0.0.251")
        self.assertIsNone(
            prepare_forwarded_frame(mcast, pc_mac, gw_mac, local_ip="192.168.0.104",
                                    gateway_ip="192.168.0.1", tracked_ips=tracked, device_macs=macs)
        )
        self_pkt = self._build_eth_ipv4(pc_mac, gw_mac, "8.8.8.8", "192.168.0.104")
        self.assertIsNone(
            prepare_forwarded_frame(self_pkt, pc_mac, gw_mac, local_ip="192.168.0.104",
                                    gateway_ip="192.168.0.1", tracked_ips=tracked | {"192.168.0.104"},
                                    device_macs=macs)
        )

    def test_this_pc_and_gateway_strictly_excluded_from_meter(self):
        """This PC and Router Gateway must never be tracked or sampled as client targets."""
        meter = DeviceMeter()
        # Simulate running meter-all safely without touching Npcap DLL
        meter._state = "running"
        meter._running = False
        meter._meter_all = True
        meter._gateway_ip = "192.168.0.1"
        meter._local_ip = "192.168.0.104"
        meter._tracked_ips = {"192.168.0.103"}

        meter.register_device("192.168.0.1", "c8:3a:35:30:1c:28")
        meter.register_device("192.168.0.104", "7c:b5:66:16:38:0d")
        meter.record_bytes("192.168.0.1", 5000, 5000)
        meter.record_bytes("192.168.0.104", 9000, 9000)

        self.assertIsNone(meter.sample("192.168.0.1"))
        self.assertIsNone(meter.sample("192.168.0.104"))
        self.assertEqual(meter.get_metered_ips(), ["192.168.0.103"])

        # Refuse single-target start on Gateway or This PC
        r_gw = meter.start("192.168.0.1", "c8:3a:35:30:1c:28", "192.168.0.1", "c8:3a:35:30:1c:28", local_ip="192.168.0.104")
        self.assertEqual(r_gw["state"], "error")

    def test_virtual_adapter_filtering(self):
        self.assertTrue(_is_virtual_desc("Microsoft Wi-Fi Direct Virtual Adapter #2"))
        self.assertTrue(_is_virtual_desc("WAN Miniport (Network Monitor)"))
        self.assertTrue(_is_virtual_desc("Tailscale Tunnel"))
        self.assertFalse(_is_virtual_desc("Intel(R) Wi-Fi 6E AX211 160MHz"))
        self.assertFalse(_is_virtual_desc("Realtek PCIe GbE Family Controller"))



if __name__ == "__main__":
    unittest.main()
