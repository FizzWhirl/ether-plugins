import unittest

from check_artifacts import verify_catalogue_review


class TCPReview(unittest.TestCase):
    def setUp(self):
        tcp = {"destinations": ["operator"], "caSetting": "certificateAuthority",
               "insecureSetting": "skipVerify"}
        self.entry = {"id": "example.directory", "kind": "integration", "permissions": {"tcp": tcp}}
        self.version = {"version": "1.0.0", "minEther": "0.4.2"}
        self.manifest = {"id": self.entry["id"], "version": self.version["version"],
                         "ether": {"kind": "integration", "permissions": {"tcp": tcp.copy()}}}

    def check(self):
        verify_catalogue_review("directory", self.entry, self.version, self.manifest)

    def test_reviewed(self):
        self.check()
        self.version["minEther"] = "0.4.2-beta.5"
        self.check()
        self.version["permissions"] = {"tcp": {"destinations": ["directory.example.org:636"]}}
        self.manifest["ether"]["permissions"] = self.version["permissions"]
        self.check()

    def test_invalid_shape(self):
        for bad in (None, [], {}, {"destinations": "operator"}, {"destinations": []},
                    {"destinations": ["operator"] * 33}, {"destinations": [1]},
                    {"destinations": ["127.0.0.1:636"]}, {"destinations": ["a.local:636"]},
                    {"destinations": ["directory.example.org:65536"]},
                    {"destinations": ["operator"], "extra": True},
                    {"destinations": ["operator"], "caSetting": False},
                    {"destinations": ["operator"], "insecureSetting": 1}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "tcp"):
                self.manifest["ether"]["permissions"]["tcp"] = bad
                self.check()

    def test_unreviewed(self):
        tcp = self.manifest["ether"]["permissions"]["tcp"]
        for change in ({"destinations": ["operator", "directory.example.org:636"]},
                       {"caSetting": "otherCA"}, {"insecureSetting": "otherSwitch"}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "beyond the catalogue review"):
                self.manifest["ether"]["permissions"]["tcp"] = {**tcp, **change}
                self.check()
        for field in ("caSetting", "insecureSetting", "tcp"):
            with self.subTest(removed=field), self.assertRaisesRegex(ValueError, "beyond the catalogue review"):
                self.manifest["ether"]["permissions"] = {} if field == "tcp" else {
                    "tcp": {k: v for k, v in tcp.items() if k != field}
                }
                self.check()
        self.version["permissions"] = {}
        self.manifest["ether"]["permissions"]["tcp"] = tcp
        with self.assertRaisesRegex(ValueError, "beyond the catalogue review"):
            self.check()

    def test_unsupported_minimum(self):
        for minimum in (None, "0.4.1", "0.4.2-beta.4"):
            with self.subTest(minimum=minimum), self.assertRaisesRegex(ValueError, "minEther"):
                self.version["minEther"] = minimum
                self.check()
