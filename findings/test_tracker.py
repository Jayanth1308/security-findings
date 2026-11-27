import unittest

from tracker import UNMARKED, Tracker


class TrackerTest(unittest.TestCase):
    def test_stays_open_until_it_is_gone(self) -> None:
        tracker = Tracker()
        self.assertEqual(tracker.observe("disk-encryption", True), "open")
        self.assertEqual(tracker.observe("disk-encryption", True), "open")
        self.assertEqual(tracker.observe("disk-encryption", False), "resolved")

    def test_reopens_when_it_returns(self) -> None:
        tracker = Tracker()
        tracker.observe("public-bucket", True)
        tracker.observe("public-bucket", False)
        self.assertEqual(tracker.observe("public-bucket", True), "open")

    def test_unseen_check_is_unmarked(self) -> None:
        tracker = Tracker()
        self.assertEqual(tracker.observe("private-api", None), UNMARKED)
        self.assertNotEqual(tracker.state("private-api"), "clear")


if __name__ == "__main__":
    unittest.main()
