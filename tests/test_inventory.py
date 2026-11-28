import ipaddress
import unittest
from scan import parse_arp, checked_network
from vendor_lookup import lookup

class InventoryTests(unittest.TestCase):
    def test_mac(self):
        self.assertEqual(parse_arp("? (192.168.0.1) at 0:11:22:3:4:5 on en0"), {"192.168.0.1":"00:11:22:03:04:05"})
    def test_linux(self):
        self.assertEqual(parse_arp("? (10.0.0.4) at 00:11:22:33:44:55 [ether] on eth0"), {"10.0.0.4":"00:11:22:33:44:55"})
    def test_incomplete(self):
        self.assertFalse(parse_arp("? (192.168.0.2) at (incomplete)"))
    def test_lookup(self):
        self.assertEqual(lookup("00:11:22:30:40:50", {"001122":"A","0011223":"B","001122304":"C"}), "C")
    def test_random_mac(self):
        self.assertIn("Locally administered", lookup("02:11:22:30:40:50", {}))
    def test_bounds(self):
        attached=[ipaddress.IPv4Network("192.168.0.0/24")]
        self.assertEqual(str(checked_network("192.168.0.0/25",attached)), "192.168.0.0/25")
        for cidr in ("192.168.1.0/24","192.168.0.0/23","8.8.8.0/24"):
            with self.assertRaises(ValueError): checked_network(cidr,attached)

if __name__=="__main__": unittest.main()
