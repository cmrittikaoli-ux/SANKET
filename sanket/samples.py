"""Generates a realistic-looking sample confidential PDF for demos and tests."""
from __future__ import annotations

import pymupdf

TITLE = "Ministry of Examinations - Paper Setting Committee"
BODY = [
    ("Subject", "Final question paper allocation, Session 2026-B (RESTRICTED)"),
    ("Ref. No.", "PSC/2026/B/0417"),
]
PARAS = [
    "1. The final question papers for the Session 2026-B examinations have been approved by the "
    "committee. Printing will take place at the secured facility under the supervision of two "
    "nominated officers. No copy may leave the facility before the notified date.",
    "2. Each committee member receives this circular through the secure document system. Every "
    "opening of this document is signed with the member's own post-quantum key and recorded on the "
    "offline ledger. Copies are individually traceable.",
    "3. Allocation of paper sets to regional centres: North zone - Set A and Set D; South zone - "
    "Set B; East zone - Set C and Set E; West zone - Set F. Reserve sets G and H remain sealed at "
    "headquarters and will be released only on written instruction.",
    "4. Any request for change in allocation must be made in writing to the Chairperson not later "
    "than 72 hours before the examination. Verbal instructions will not be accepted.",
    "5. Members are reminded that disclosure of the contents of this circular is an offence. The "
    "committee will initiate proceedings against any member whose copy is found outside the "
    "authorised circle.",
]
TABLE = [("Centre", "Set", "Sealed packets", "Escort officer"),
         ("Delhi North", "A", "1,240", "Insp. R. Mehta"),
         ("Chennai", "B", "980", "Insp. K. Iyer"),
         ("Kolkata", "C", "1,105", "Insp. S. Das"),
         ("Mumbai", "F", "1,410", "Insp. A. Kulkarni")]


def make_sample_pdf(path: str, pages: int = 2) -> None:
    doc = pymupdf.open()
    for pno in range(pages):
        page = doc.new_page(width=595, height=842)  # A4 in points
        y = 60
        page.insert_text((56, y), TITLE, fontsize=15, fontname="hebo")
        y += 26
        page.draw_line((56, y), (539, y), color=(0.2, 0.2, 0.2), width=0.8)
        y += 22
        for k, v in BODY:
            page.insert_text((56, y), f"{k}:", fontsize=10.5, fontname="hebo")
            page.insert_text((140, y), v, fontsize=10.5, fontname="helv")
            y += 17
        y += 10
        for para in PARAS if pno == 0 else PARAS[::-1]:
            rect = pymupdf.Rect(56, y, 539, y + 80)
            left = page.insert_textbox(rect, para, fontsize=10.5, fontname="tiro", align=pymupdf.TEXT_ALIGN_JUSTIFY)
            y += 80 - left + 8
        y += 6
        col = [56, 176, 246, 356]
        for r, row in enumerate(TABLE):
            for c, cell in enumerate(row):
                page.insert_text((col[c], y), cell, fontsize=10, fontname="hebo" if r == 0 else "helv")
            y += 18
            page.draw_line((56, y - 13), (539, y - 13), color=(0.75, 0.75, 0.75), width=0.5)
        y += 20
        page.insert_text((56, y), f"Page {pno + 1} of {pages}", fontsize=9, fontname="helv", color=(0.4, 0.4, 0.4))
        page.insert_text((380, 790), "Chairperson, PSC", fontsize=10.5, fontname="hebo")
    doc.save(path)
    doc.close()
