"""Role and filed-name semantics for synthetic IRS occurrences."""

from dataclasses import replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from research_console import irs_fixture
from research_console.sources import SOURCES, Query, get_record, history, search


def extra_group(filing, sql, values, group):
    """Add one import row and its original group before the fixture is locked."""
    populate = irs_fixture._populate

    def extended(db, release):
        originals = populate(db, release)
        db.execute(sql, values)
        artifact = originals[filing]
        xml = artifact.xml.replace(b"</IRS990>", group.encode() + b"</IRS990>")
        originals[filing] = replace(artifact, xml=xml, digest=sha256(xml).hexdigest())
        return originals

    return patch.object(irs_fixture, "_populate", extended)


def business(line1, line2):
    return extra_group("F1", """
        INSERT INTO irs990_contractor_compensation_grp
        (filing_id, person_nm, business_name_line1_txt, business_name_line2_txt)
        VALUES ('F1', 'Jordan Example', ?, ?)
    """, (line1, line2), f"""<ContractorCompensationGrp>
        <PersonNm>Jordan Example</PersonNm>
        <BusinessName><BusinessNameLine1Txt>{line1}</BusinessNameLine1Txt>
        <BusinessNameLine2Txt>{line2}</BusinessNameLine2Txt></BusinessName>
    </ContractorCompensationGrp>""")


def section_a(title, officer, director, key_employee):
    indicators = "".join(f"<{tag}>{value}</{tag}>" for tag, value in (
        ("OfficerInd", officer), ("IndividualTrusteeOrDirectorInd", director),
        ("KeyEmployeeInd", key_employee),
    ) if value is not None)
    return extra_group("F2", """
        INSERT INTO officers
        (filing_id, person_name, title_txt, is_officer, is_director, is_key_employee)
        VALUES ('F2', 'Jordan Example', ?, ?, ?, ?)
    """, (title, officer, director, key_employee), f"""<Form990PartVIISectionAGrp>
        <PersonNm>Jordan Example</PersonNm><TitleTxt>{title}</TitleTxt>{indicators}
    </Form990PartVIISectionAGrp>""")


class IRSRoles(unittest.TestCase):
    def test_business_label_preserves_all_filed_names(self):
        for line1, line2, label in (
            ("Acme-", "Example LLC", "Acme-Example LLC"),
            ("Acme", "Example LLC", "Acme Example LLC"),
            ("Acme LLC", "ACME LLC", "Acme LLC"),
        ):
            with self.subTest(label=label), business(line1, line2):
                page = search("irs", Query(label.lower(), kind="business", role="contractor"))
                self.assertEqual((page.status, page.total), ("complete", 1))
                record = page.hits[0].record
                self.assertEqual((record.kind, record.role, record.name),
                                 ("business", "contractor", label))
                self.assertIsNone(record.amount_cents)
                details = dict(record.details)
                self.assertEqual(details["Person name"], "Jordan Example")
                self.assertEqual(details["Business name line 1"], line1)
                self.assertEqual(details["Business name line 2"], line2)
                self.assertEqual(get_record("irs", record.key), record)
                self.assertEqual(history(record), (record,))
                self.assertEqual(search("irs", Query(label)).total, 0)
                self.assertEqual(search("irs", Query("Jordan Example")).total, 0)
                self.assertEqual(search("irs", Query("Acme", kind="business")).total, 0)

    def test_affirmative_officer_indicator_with_other_roles(self):
        for flag in ("X", "1", "true", "T", "yes", "y"):
            with self.subTest(flag=flag), section_a("President", flag, "X", "X"):
                page = search("irs", Query("Jordan Example", role="officer"))
                self.assertEqual((page.status, page.total), ("complete", 1))
                record = page.hits[0].record
                self.assertEqual((record.kind, record.role), ("person", "officer"))
                details = dict(record.details)
                self.assertEqual(details["Position"], "President")
                self.assertEqual(details["Director or trustee"], "Yes")
                self.assertEqual(details["Key employee"], "Yes")
                self.assertEqual(details["Former"], "Not marked")
                self.assertEqual(get_record("irs", record.key), record)
                self.assertEqual(history(record), (record,))

    def test_title_director_and_key_employee_do_not_establish_officer_status(self):
        self.assertEqual(set(SOURCES["irs"].roles), {"contractor", "officer"})
        for flags in ((None, "X", None), ("0", None, "X"), ("false", None, None)):
            with self.subTest(flags=flags), section_a("Officer", *flags):
                for role in ("officer", ""):
                    page = search("irs", Query("Jordan Example", role=role))
                    self.assertEqual((page.status, page.total, page.hits), ("complete", 0, ()))

    def test_institutional_trustee_is_not_masked_by_a_negative_individual_flag(self):
        with extra_group("F2", """
            INSERT INTO officers (filing_id, person_name, is_officer, is_director)
            VALUES ('F2', 'Jordan Example', 'X', 'X')
        """, (), """<Form990PartVIISectionAGrp>
            <PersonNm>Jordan Example</PersonNm><OfficerInd>X</OfficerInd>
            <IndividualTrusteeOrDirectorInd>0</IndividualTrusteeOrDirectorInd>
            <InstitutionalTrusteeInd>X</InstitutionalTrusteeInd>
        </Form990PartVIISectionAGrp>"""):
            page = search("irs", Query("Jordan Example", role="officer"))
            self.assertEqual((page.status, page.total), ("complete", 1))
            self.assertEqual(dict(page.hits[0].record.details)["Director or trustee"], "Yes")
