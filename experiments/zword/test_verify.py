import unittest
from verify import validate_rows
class ByteEvidenceTests(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(validate_rows(b"\x01\x83\xff\x07", [{"bytes":"83ff07","file_offset":1,"size":3}], ["83ff07"]),1)
    def test_wrong_offset(self):
        with self.assertRaises(ValueError):
            validate_rows(b"\x01\x83\xff\x07", [{"bytes":"83ff07","file_offset":0,"size":3}], ["83ff07"])
    def test_out_of_bounds(self):
        with self.assertRaises(ValueError):
            validate_rows(b"\x83", [{"bytes":"83ff07","file_offset":0,"size":3}], ["83ff07"])
    def test_wrong_declared_bytes(self):
        with self.assertRaises(ValueError):
            validate_rows(b"\x83\xff\x07",[{"bytes":"83ff07","file_offset":0,"size":3}],["999999"])
if __name__=="__main__":unittest.main()
