"""Exports never turn text into a working spreadsheet formula (CSV injection): names come from the network and the
tribe, so a PC named =HYPERLINK(...) must stay text. And PowerShell quoting can't be ended early by a curly quote."""
import csv
import sys
import zipfile

import pytest

from nomad.exporting import csv_cell, csv_uncell, keep_text, write_csv
from nomad.ipam.spreadsheet import read_pages
from nomad.system import ps_quote

DANGEROUS = ["=HYPERLINK(\"http://x\",\"y\")", "+cmd|' /C calc'!A0", "-1+1", "@SUM(A1:A2)", "\t=1", "\r=1"]


@pytest.mark.parametrize("text", DANGEROUS)
def test_text_that_starts_like_a_formula_is_quoted(text):
    assert csv_cell(text) == "'" + text
    assert csv_uncell(csv_cell(text)) == text


@pytest.mark.parametrize("value", ["-65", "+3", "-2.5", "-", "ok", "", 7, 1.5, None, "a=b"])
def test_numbers_and_ordinary_text_are_left_alone(value):
    assert csv_cell(value) == value


def test_an_apostrophe_of_our_own_isnt_taken_off_ordinary_text():
    assert csv_uncell("'quoted'") == "'quoted'"


def test_write_csv_quotes_formulas_but_not_the_header(tmp_path):
    path = tmp_path / "out.csv"
    write_csv(path, [["=1+1", "-65", "pc1"]], header=["=Name", "RSSI", "Host"])
    with open(path, newline="", encoding="utf-8-sig") as file:
        rows = list(csv.reader(file))
    assert rows == [["=Name", "RSSI", "Host"], ["'=1+1", "-65", "pc1"]]


def test_a_csv_read_back_by_the_ipam_import_has_the_text_as_it_was(tmp_path):
    path = tmp_path / "back.csv"
    write_csv(path, [["10.0.0.5", "=evil()"]], header=["Address", "Name"])
    assert read_pages(str(path))[0][1] == [["Address", "Name"], ["10.0.0.5", "=evil()"]]


def test_keep_text_stores_formula_looking_text_as_text(tmp_path):
    from openpyxl import Workbook, load_workbook
    book = Workbook()
    sheet = book.active
    sheet.append(["=HYPERLINK(\"http://x\",\"y\")", "ok", 5])
    sheet.append([None, None])
    sheet.append(["=1+1"])
    keep_text(sheet)
    path = tmp_path / "out.xlsx"
    book.save(path)
    assert "<f>" not in zipfile.ZipFile(path).read("xl/worksheets/sheet1.xml").decode("utf-8")
    back = load_workbook(path, data_only=True).active
    assert [cell.value for cell in back[1]] == ["=HYPERLINK(\"http://x\",\"y\")", "ok", 5]
    assert back["A3"].value == "=1+1"


def test_ps_quote_doubles_every_kind_of_single_quote():
    assert ps_quote("plain") == "'plain'"
    assert ps_quote("it's") == "'it''s'"
    assert ps_quote("a’b‘c‚d‛e") == "'a’’b‘‘c‚‚d‛‛e'"


@pytest.mark.skipif(sys.platform != "win32", reason="Needs Windows PowerShell")
@pytest.mark.parametrize("value", ["it's", "a’; Write-Output PWNED; ‘", "‘’‚‛'"])
def test_powershell_reads_a_quoted_value_back_as_it_was(value):
    from nomad.system import run_powershell
    script = f"[Console]::OutputEncoding = [Text.Encoding]::UTF8; Write-Output {ps_quote(value)}"
    assert run_powershell(script).strip() == value
