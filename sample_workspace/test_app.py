import unittest

from app import calculate_discount


class TestCalculator(unittest.TestCase):
    def test_ten_percent_discount(self) -> None:
        self.assertEqual(calculate_discount(1000, 10), 900)


if __name__ == "__main__":
    unittest.main()
