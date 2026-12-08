"""Descriptions must explain a match without changing evidence or verdict strength."""
import unittest
import yara

from decompai.static_analysis.worker import record_matches
from decompai.static_analysis.yara_descriptions import describe_rule


class YaraDescriptionTests(unittest.TestCase):
    def test_known_properties_do_not_claim_valid_signature(self):
        text = describe_rule("HasDigitalSignature", {}, "packer_compiler_signatures.yar")
        self.assertIn("не проверяет", text)
        self.assertNotEqual(text, describe_rule("HasDigitalSignature", {}, "custom.yar"))

    def test_unknown_rule_preserves_author_metadata_and_real_evidence(self):
        rules = yara.compile(source='''rule UnknownRule {
            meta: description = "Author description" score = 55
            strings: $a = "MATCH"
            condition: $a
        }''')
        report = dict(pe={"sections": []}, findings=[], evidence=[], limits=[])
        record_matches(b"MATCH", report, rules.match(data=b"MATCH"), {"default": "custom.yar"})
        finding, = report["findings"]
        self.assertIn("Специального русского пояснения", finding["description"])
        self.assertEqual(finding["metadata"]["description"], "Author description")
        self.assertEqual(finding["metadata"]["score"], 55)
        self.assertEqual(finding["evidence_ids"], [report["evidence"][0]["id"]])
        self.assertEqual(report["evidence"][0]["offset"], 0)

    def test_localized_metadata_and_non_string_description(self):
        self.assertEqual(describe_rule("custom", {"description_ru": "Описание автора"}, "custom.yar"), "Описание автора")
        self.assertIn("Выполнено условие", describe_rule("custom", {"description": 42}, "custom.yar"))
        self.assertIn("не подтверждает", describe_rule("screenshot", {}, "capabilities.yar"))
        self.assertIn("инструмента сборки", describe_rule("Borland_Delphi_30_", {}, "peid.yar"))
