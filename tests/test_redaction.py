from __future__ import annotations

import json
import unicodedata
import unittest

from redacted_context_mcp.defaults import HEADING_LINE_RE, PLACEHOLDER_RE
from redacted_context_mcp.models import RedactionConfig
from redacted_context_mcp.paths import path_id
from redacted_context_mcp.redaction import Redactor
from tests.fixtures import FakeDetector


class RedactionBenchmarkTest(unittest.TestCase):
    def test_secret_and_identifier_leak_benchmark(self) -> None:
        raw_values = [
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
            "sk-abcdefghijklmnopqrstuvwxyz123456",
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "superSecret1234",
            "-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----",
            "123-45-6789",
            "4111 1111 1111 1111",
            "10.12.30.4",
            "550e8400-e29b-41d4-a716-446655440000",
            "private.internal",
        ]
        text = f"""
AWS key: {raw_values[0]}
GitHub token: {raw_values[1]}
OpenAI token: {raw_values[2]}
Authorization: {raw_values[3]}
password = {raw_values[4]}
PEM:
{raw_values[5]}
SSN: {raw_values[6]}
Card: {raw_values[7]}
Host IP: {raw_values[8]}
Trace id: {raw_values[9]}
Domain: {raw_values[10]}
"""
        redacted = Redactor(RedactionConfig(salt="test-salt")).redact(text)

        for raw in raw_values:
            self.assertNotIn(raw, redacted)
        self.assertRegex(redacted, r"\[SECRET_[0-9a-f]{32}\]")
        self.assertRegex(redacted, r"\[SSN_[0-9a-f]{32}\]")
        self.assertRegex(redacted, r"\[CARD_[0-9a-f]{32}\]")
        self.assertRegex(redacted, r"\[IP_[0-9a-f]{32}\]")
        self.assertRegex(redacted, r"\[ID_[0-9a-f]{32}\]")
        self.assertRegex(redacted, r"\[DOMAIN_[0-9a-f]{32}\]")

    def test_placeholders_are_stable_for_same_salt(self) -> None:
        config = RedactionConfig(people=("Alice Example",), salt="same-salt")
        first = Redactor(config).redact("Alice Example met Alice Example.")
        second = Redactor(config).redact("Alice Example met Alice Example.")

        self.assertEqual(first, second)
        self.assertEqual(first.count("[PERSON_"), 2)

    def test_path_ids_are_salted_and_stable(self) -> None:
        rel = "context/Client Alpha notes.md"

        self.assertEqual(path_id(rel, "salt-one"), path_id(rel, "salt-one"))
        self.assertNotEqual(path_id(rel, "salt-one"), path_id(rel, "salt-two"))
        self.assertRegex(path_id(rel, "salt-one"), r"^p_[0-9a-f]{12}$")

    def test_extended_profile_redacts_service_account_identifiers(self) -> None:
        raw = "sp-lighthouse-ingest-prod"
        redacted = Redactor(
            RedactionConfig(salt="test-salt", detector_profile="extended")
        ).redact(f"Use `{raw}` for ingestion.")

        self.assertNotIn(raw, redacted)
        self.assertRegex(redacted, r"\[SERVICE_ACCOUNT_[0-9a-f]{32}\]")


class DomainBoundaryTest(unittest.TestCase):
    def test_domain_at_the_end_of_a_sentence_is_redacted(self) -> None:
        for mode in ("balanced", "strict"):
            for end in (".", ".\r\n", ". Then", "..", "!"):
                with self.subTest(mode=mode, end=end):
                    redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)
                    domain = redactor.placeholder("DOMAIN", "db01.internal.example")

                    self.assertEqual(
                        redactor.redact(f"connect to db01.internal.example{end}"),
                        f"connect to {domain}{end}",
                    )

    def test_country_code_domains_are_redacted(self) -> None:
        values = ("ugyfel.hu", "client.co.uk", "db.acme.de", "a.example.com.au", "Acme.it", "firma.pl")
        for mode in ("balanced", "strict"):
            for value in values:
                with self.subTest(mode=mode, value=value):
                    redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)
                    domain = redactor.placeholder("DOMAIN", value)

                    self.assertEqual(redactor.redact(f"see {value} now"), f"see {domain} now")
                    self.assertEqual(redactor.redact(f"see {value}."), f"see {domain}.")

    def test_email_and_url_keep_their_category_on_country_code_domains(self) -> None:
        redactor = Redactor(RedactionConfig(salt="test-salt"), mode="balanced")

        self.assertEqual(
            redactor.redact("mail me@ugyfel.hu or open https://ugyfel.hu/x"),
            f"mail {redactor.placeholder('EMAIL', 'me@ugyfel.hu')} or open "
            f"{redactor.placeholder('URL', 'https://ugyfel.hu/x')}",
        )

    def test_file_names_and_code_are_not_country_code_domains(self) -> None:
        texts = (
            "see README.md and main.rs",
            "user.id and request.user.id",
            "model.to(device) then df.at[0]",
            "done.It was late",
            "pd.NA here",
            "app.db and index.js",
            "e.g. this, i.e. that",
        )
        redactor = Redactor(RedactionConfig(salt="test-salt"), mode="balanced")
        for text in texts:
            with self.subTest(text=text):
                self.assertEqual(redactor.redact(text), text)


class ProperNameLineBreakTest(unittest.TestCase):
    def test_blank_line_ends_a_proper_name(self) -> None:
        for newline in ("\n", "\r\n", "\r"):
            with self.subTest(newline=repr(newline)):
                redactor = Redactor(RedactionConfig(salt="test-salt"), mode="balanced")
                text = f"Avery Example{newline}{newline}Jordan Sample met here."

                self.assertEqual(
                    redactor.redact(text),
                    f"{redactor.placeholder('PERSON', 'Avery Example')}{newline}{newline}"
                    f"{redactor.placeholder('PERSON', 'Jordan Sample')} met here.",
                )

    def test_whitespace_only_line_ends_a_proper_name(self) -> None:
        redactor = Redactor(RedactionConfig(salt="test-salt"), mode="balanced")

        self.assertEqual(
            redactor.redact("Avery Example\n \t\nJordan Sample"),
            f"{redactor.placeholder('PERSON', 'Avery Example')}\n \t\n"
            f"{redactor.placeholder('PERSON', 'Jordan Sample')}",
        )

    def test_name_wrapped_onto_the_next_line_is_one_placeholder(self) -> None:
        redactor = Redactor(RedactionConfig(salt="test-salt"), mode="balanced")
        placeholder = redactor.placeholder("PERSON", "Avery\nExample")

        self.assertEqual(redactor.redact("We met Avery\nExample today."), f"We met {placeholder} today.")
        self.assertEqual(
            redactor.redact("We met Avery\nExample today.", preserve_line_count=True),
            f"We met {placeholder}\n today.",
        )


class HeadingRedactionTest(unittest.TestCase):
    def test_heading_line_pattern(self) -> None:
        for line in ("# Notes", "###### Notes", "   ## Notes", "##", "## \t", "#\tNotes"):
            with self.subTest(line=line):
                self.assertIsNotNone(HEADING_LINE_RE.fullmatch(line))
        for line in ("#Notes", "####### Notes", "    ## Notes", "\t## Notes", "text ## Notes"):
            with self.subTest(line=line):
                self.assertIsNone(HEADING_LINE_RE.fullmatch(line))
                self.assertEqual(HEADING_LINE_RE.findall(line), [])
        self.assertEqual(HEADING_LINE_RE.findall("a\r## B\r\n# C\nd ## E\n"), ["## B", "# C"])

    def test_generic_heading_words_are_kept_in_both_modes(self) -> None:
        text = "# Project Status Update\n\n## Next Steps\n\n### Open Questions\n\n## Budget\n\n# Demo Contacts\n"
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                self.assertEqual(Redactor(RedactionConfig(salt="test-salt"), mode=mode).redact(text), text)

    def test_proper_name_does_not_leave_a_heading_line(self) -> None:
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)
                person = redactor.placeholder("PERSON", "Avery Example")

                self.assertEqual(
                    redactor.redact("### Open Questions\nAvery Example joined late.\n"),
                    f"### Open Questions\n{person} joined late.\n",
                )

    def test_names_in_headings_are_still_redacted(self) -> None:
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)
                person = redactor.placeholder("PERSON", "Avery Example")
                codename = redactor.placeholder("PERSON", "Harbor")

                self.assertEqual(redactor.redact("## Avery Example\n"), f"## {person}\n")
                self.assertEqual(redactor.redact("## Contact Avery Example\n"), f"## Contact {person}\n")
                self.assertEqual(redactor.redact("## Project Harbor Rollout\n"), f"## Project {codename} Rollout\n")

    def test_strict_mode_redacts_single_names_in_headings(self) -> None:
        redactor = Redactor(RedactionConfig(salt="test-salt"), mode="strict")
        entity = redactor.placeholder("ENTITY", "Avery")

        self.assertEqual(redactor.redact("## Notes for Avery\n"), f"## Notes for {entity}\n")

    def test_heading_words_stay_redacted_outside_headings(self) -> None:
        redactor = Redactor(RedactionConfig(salt="test-salt"), mode="balanced")
        person = redactor.placeholder("PERSON", "Next Steps")

        self.assertEqual(redactor.redact("#Next Steps\n"), f"#{person}\n")
        self.assertEqual(redactor.redact("    ## Next Steps\n"), f"    ## {person}\n")
        self.assertEqual(redactor.redact("see Next Steps below.\n"), f"see {person} below.\n")

    def test_detectors_still_redact_kept_heading_words(self) -> None:
        config = RedactionConfig(salt="test-salt")
        detector = FakeDetector({"Next Steps": "SENSITIVE", "zorvane": "PERSON"})
        redactor = Redactor(config, mode="balanced", detectors=(detector,))
        expected = Redactor(config)

        self.assertEqual(
            redactor.redact("## Next Steps\n## Contact Avery Example\nask zorvane\n"),
            f"## {expected.placeholder('SENSITIVE', 'Next Steps')}\n"
            f"## Contact {expected.placeholder('PERSON', 'Avery Example')}\n"
            f"ask {expected.placeholder('PERSON', 'zorvane')}\n",
        )


class IdentityLabelTest(unittest.TestCase):
    LABELS = (
        "Attendees",
        "Participant",
        "Stakeholders",
        "Owner",
        "Contact",
        "Authors",
        "Reviewer",
        "Approvers",
        "Speaker",
        "Presenters",
    )

    def test_capitalized_label_is_kept_and_names_after_it_are_redacted(self) -> None:
        for mode in ("balanced", "strict"):
            for label in self.LABELS:
                with self.subTest(mode=mode, label=label):
                    redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)
                    avery = redactor.placeholder("PERSON", "Avery")
                    jordan = redactor.placeholder("PERSON", "Jordan")

                    self.assertEqual(redactor.redact(f"{label}: Avery, Jordan\n"), f"{label}: {avery}, {jordan}\n")

    def test_label_keeps_a_multi_word_name_whole(self) -> None:
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)
                person = redactor.placeholder("PERSON", "Avery Example")

                self.assertEqual(redactor.redact("Owner: Avery Example\n"), f"Owner: {person}\n")

    def test_short_names_after_a_label_are_redacted(self) -> None:
        for mode in ("balanced", "strict"):
            for label in ("Attendees", "attendees"):
                with self.subTest(mode=mode, label=label):
                    redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)
                    names = ", ".join(redactor.placeholder("PERSON", name) for name in ("Avery", "Kim", "Al"))

                    self.assertEqual(redactor.redact(f"{label}: Avery, Kim, Al\n"), f"{label}: {names}\n")

    def test_label_on_the_next_line_is_not_joined_to_a_name(self) -> None:
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)
                avery = redactor.placeholder("PERSON", "Avery Example")
                kim = redactor.placeholder("PERSON", "Kim")
                jordan = redactor.placeholder("PERSON", "Jordan")

                self.assertEqual(
                    redactor.redact("Attendees: Avery Example, Kim\nOwner: Jordan\n"),
                    f"Attendees: {avery}, {kim}\nOwner: {jordan}\n",
                )
                self.assertEqual(
                    redactor.redact("Owner: Avery Example\n  contacts : Jordan\n"),
                    f"Owner: {avery}\n  contacts : {jordan}\n",
                )

    def test_label_after_other_capitalized_words_is_kept(self) -> None:
        cases = (
            ("Project Owner: Bob\n", "Owner: ", "Bob"),
            ("Primary Contact: Avery Example\n", "Contact: ", "Avery Example"),
            ("Key Stakeholders : Kim\n", "Stakeholders : ", "Kim"),
        )
        for mode in ("balanced", "strict"):
            for text, label, name in cases:
                with self.subTest(mode=mode, text=text):
                    redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)
                    redacted = redactor.redact(text)

                    self.assertTrue(redacted.endswith(f"{label}{redactor.placeholder('PERSON', name)}\n"), redacted)

        redactor = Redactor(RedactionConfig(salt="test-salt"), mode="balanced")
        self.assertEqual(
            redactor.redact("Project Owner: Bob\n"),
            f"Project Owner: {redactor.placeholder('PERSON', 'Bob')}\n",
        )

    def test_upper_case_label_survives_strict_mode(self) -> None:
        redactor = Redactor(RedactionConfig(salt="test-salt"), mode="strict")

        self.assertEqual(
            redactor.redact("OWNER: Avery\n"),
            f"OWNER: {redactor.placeholder('PERSON', 'Avery')}\n",
        )

    def test_speaker_labels_are_still_redacted(self) -> None:
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                redactor = Redactor(RedactionConfig(salt="test-salt"), mode=mode)

                self.assertEqual(
                    redactor.redact("Avery: thanks, all good\n"),
                    f"{redactor.placeholder('PERSON', 'Avery')}: thanks, all good\n",
                )


class ConfiguredTermFormsTest(unittest.TestCase):
    CONFIG = RedactionConfig(
        salt="test-salt",
        clients=("Acme Foods",),
        people=("Éva Kovács", unicodedata.normalize("NFD", "İpek Şahin"), "Jordan Whitfield"),
        allow=("May",),
    )

    def check(self, text: str, *, categories: list[str], shown: str) -> None:
        """``text`` keeps only ``shown`` besides its placeholders, and restores exactly."""
        for mode in ("balanced", "strict"):
            with self.subTest(text=text, mode=mode):
                redactor = Redactor(self.CONFIG, mode=mode)
                redacted = redactor.redact(text)
                self.assertEqual([match[1:].split("_")[0] for match in PLACEHOLDER_RE.findall(redacted)], categories)
                self.assertEqual(PLACEHOLDER_RE.sub("", redacted), shown)
                values = redactor.rehydration_map()
                self.assertEqual(PLACEHOLDER_RE.sub(lambda match: values[match[0]], redacted), text)

    def test_right_after_an_escaped_line_break_or_tab(self) -> None:
        for escape in (r"\n", r"\r\n", r"\t"):
            self.check(
                f'{{"text": "hi{escape}Jordan Whitfield{escape}acme foods"}}',
                categories=["PERSON", "CLIENT"],
                shown=f'{{"text": "hi{escape}{escape}"}}',
            )

    def test_accents_in_every_stored_form(self) -> None:
        for name in ("Éva Kovács", "éva kovács", "ÉVA KOVÁCS", "İpek Şahin"):
            text = f"ask {name} now"
            decomposed = unicodedata.normalize("NFD", text)
            for form in (text, decomposed, json.dumps(text), json.dumps(decomposed), json.dumps(f"hi\n{text}")):
                stored = form[form.index("ask ") + 4 : form.index(" now")]
                self.check(form, categories=["PERSON"], shown=form.replace(stored, ""))
        for form in ("NFC", "NFD"):
            path = unicodedata.normalize(form, "notes/éva_kovács.md")
            self.assertRegex(Redactor(self.CONFIG, mode="balanced").redact_path(path), r"/\[PERSON_[0-9a-f]{32}\]\.md$")

    def test_the_longest_term_wins_however_it_is_stored(self) -> None:
        short, long = unicodedata.normalize("NFD", "Société Générale"), "Société Générale SA"
        redactor = Redactor(RedactionConfig(salt="test-salt", organizations=(short, long)), mode="balanced")
        self.assertRegex(redactor.redact(f"paid {long} today"), r"^paid \[ORG_[0-9a-f]{32}\] today$")

    def test_a_capital_after_a_backslash_is_part_of_the_name(self) -> None:
        # DOMAIN\\user is not an escape, neither for allowed nor for configured words.
        self.assertNotIn("TMAY", Redactor(self.CONFIG, mode="strict").redact(r"login CORP\TMAY failed"))
        text = r"login corp\NACME foods"
        self.assertEqual(Redactor(self.CONFIG, mode="balanced").redact(text), text)


class EmailHeaderLabelTest(unittest.TestCase):
    HEADERS = (
        ("From", "avery.example@example.com"),
        ("To", "avery.sample@example.com"),
        ("Cc", "jordan@example.com"),
        ("Bcc", "kim@example.com"),
        ("Subject", "Q3 budget review"),
        ("Date", "Tue, 14 Oct 2026"),
        ("Sent", "Tuesday, October 14, 2026"),
        ("Reply-To", "avery.example@example.com"),
    )

    def config(self) -> RedactionConfig:
        return RedactionConfig(salt="test-salt", people=["Avery Example", "Avery Sample"])

    def test_header_labels_are_kept_and_addresses_redacted(self) -> None:
        text = "".join(f"{label}: {value}\n" for label, value in self.HEADERS)
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                redactor = Redactor(self.config(), mode=mode)
                lines = redactor.redact(text).splitlines()

                self.assertEqual(len(lines), len(self.HEADERS))
                for line, (label, value) in zip(lines, self.HEADERS):
                    self.assertTrue(line.startswith(f"{label}: "), line)
                    if "@" in value:
                        self.assertEqual(line, f"{label}: {redactor.placeholder('EMAIL', value)}")
                self.assertNotIn("@example.com", "\n".join(lines))
                self.assertNotIn("[PERSON_", "\n".join(lines))

    def test_upper_case_header_label_is_kept(self) -> None:
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                redactor = Redactor(self.config(), mode=mode)
                email = redactor.placeholder("EMAIL", "kim@example.com")

                self.assertEqual(redactor.redact("FROM: kim@example.com\n"), f"FROM: {email}\n")

    def test_names_and_speaker_labels_are_still_redacted(self) -> None:
        text = "From: kim@example.com\nAvery Example wrote the draft and Avery Sample reviewed it.\nJordan: sounds good.\n"
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                redactor = Redactor(self.config(), mode=mode)

                self.assertEqual(
                    redactor.redact(text),
                    f"From: {redactor.placeholder('EMAIL', 'kim@example.com')}\n"
                    f"{redactor.placeholder('PERSON', 'Avery Example')} wrote the draft and "
                    f"{redactor.placeholder('PERSON', 'Avery Sample')} reviewed it.\n"
                    f"{redactor.placeholder('PERSON', 'Jordan')}: sounds good.\n",
                )

    def test_name_ending_a_line_does_not_swallow_the_next_header_label(self) -> None:
        for mode in ("balanced", "strict"):
            with self.subTest(mode=mode):
                redactor = Redactor(self.config(), mode=mode)
                person = redactor.placeholder("PERSON", "Jordan Smith")
                email = redactor.placeholder("EMAIL", "kim@example.com")

                self.assertEqual(
                    redactor.redact("To: Jordan Smith\nSubject: status\n"),
                    f"To: {person}\nSubject: status\n",
                )
                self.assertTrue(
                    redactor.redact("Regards,\nJordan Smith\nFrom: kim@example.com\n").endswith(
                        f",\n{person}\nFrom: {email}\n"
                    )
                )

    def test_header_words_elsewhere_are_unchanged(self) -> None:
        text = "We met Jordan Smith\nFrom the start it went well.\n"
        balanced = Redactor(self.config(), mode="balanced")
        person = balanced.placeholder("PERSON", "Jordan Smith\nFrom")

        self.assertEqual(balanced.redact(text), f"We met {person} the start it went well.\n")
        strict = Redactor(self.config(), mode="strict")
        self.assertEqual(
            strict.redact("I sent the Subject line.\n"),
            f"I sent the {strict.placeholder('ENTITY', 'Subject')} line.\n",
        )


if __name__ == "__main__":
    unittest.main()
