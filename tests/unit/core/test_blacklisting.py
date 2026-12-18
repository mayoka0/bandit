#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast
from unittest import mock

import testtools

from bandit.core import blacklisting


class BlacklistingTests(testtools.TestCase):
    def test_report_issue(self):
        data = {"level": "HIGH", "message": "test {name}", "id": "B000"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("B000", issue_dict["test_id"])
        self.assertEqual("HIGH", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_report_issue_defaults(self):
        data = {"message": "test {name}"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("LEGACY", issue_dict["test_id"])
        self.assertEqual("MEDIUM", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def _blacklist_import(self, source, qualnames):
        node = ast.parse(source).body[0]
        check = {"message": "Using {name}", "qualnames": qualnames}
        config = {"Import": [check], "ImportFrom": [check]}
        context = mock.Mock(node=node)
        return blacklisting.blacklist(context, config)

    def test_blacklist_import_reports_qualname(self):
        result = self._blacklist_import(
            "import xml.sax.expatreader as bad", ["xml.sax"]
        )
        self.assertEqual("Using xml.sax", result.text)

    def test_blacklist_from_import_reports_qualname(self):
        result = self._blacklist_import("from pickle import loads", ["pickle"])
        self.assertEqual("Using pickle", result.text)

        result = self._blacklist_import("from xml import sax", ["xml.sax"])
        self.assertEqual("Using xml.sax", result.text)
