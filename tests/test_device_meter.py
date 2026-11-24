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



if __name__ == "__main__":
    unittest.main()
