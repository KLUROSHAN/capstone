"""
PDF report generation.

The report is written for somebody who was not present for the scan and may not
be a security specialist: a project supervisor, a lecturer, the person who has
to decide whether to spend a day fixing something. So each finding carries the
same three explanations the interface shows - what it means, why it matters,
what to change - rather than only a rule name and a status code.

Two things are stated plainly rather than buried, because a report that
overstates its own confidence is worse than no report:

  * whether the load phase actually stressed the target, since the load-related
    checks are inconclusive rather than clean when it did not
  * which checks could not run, and why
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

SEV_COLOUR = {
    "critical": colors.HexColor("#b3123b"),
    "high": colors.HexColor("#c2620d"),
    "medium": colors.HexColor("#8a6400"),
    "low": colors.HexColor("#0b6a8f"),
    "info": colors.HexColor("#5a6472"),
}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

INK = colors.HexColor("#1b2130")
MUTED = colors.HexColor("#5a6472")
RULE = colors.HexColor("#d4dae3")


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "t", parent=base["Title"], fontSize=19, leading=23,
            textColor=INK, alignment=TA_LEFT, spaceAfter=2,
        ),
        "subtitle": ParagraphStyle(
            "st", parent=base["Normal"], fontSize=10, leading=14, textColor=MUTED,
        ),
        "h2": ParagraphStyle(
            "h2", parent=base["Heading2"], fontSize=13, leading=16,
            textColor=INK, spaceBefore=14, spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "b", parent=base["Normal"], fontSize=9.5, leading=13.5, textColor=INK,
        ),
        "muted": ParagraphStyle(
            "m", parent=base["Normal"], fontSize=8.5, leading=12, textColor=MUTED,
        ),
        "label": ParagraphStyle(
            "l", parent=base["Normal"], fontSize=8, leading=11,
            textColor=MUTED, spaceBefore=4,
        ),
        "finding": ParagraphStyle(
            "f", parent=base["Normal"], fontSize=10.5, leading=14,
            textColor=INK, spaceBefore=2,
        ),
        "mono": ParagraphStyle(
            "mo", parent=base["Normal"], fontName="Courier", fontSize=7.8,
            leading=10.5, textColor=colors.HexColor("#333a49"),
        ),
    }


def _hex(colour: colors.Color) -> str:
    """'#rrggbb' - reportlab's inline <font color=...> needs the hash prefix."""
    return "#" + colour.hexval()[2:]


def _esc(text: Any) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def build_report(scan: dict[str, Any]) -> bytes:
    """Render a scan result dictionary as a PDF and return the bytes."""
    s = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm,
        title="Security Scan Report",
        author="Load, Performance & Security Platform",
    )

    story: list[Any] = []
    findings = scan.get("findings", [])
    summary = scan.get("summary", {}) or {}
    by_sev = summary.get("by_severity", {}) or {}

    # ------------------------------------------------------------- header
    story.append(Paragraph("Security Scan Report", s["title"]))
    story.append(Paragraph(
        f"{_esc(scan.get('url', 'unknown target'))}"
        f" &nbsp;·&nbsp; {datetime.now(timezone.utc).strftime('%d %B %Y, %H:%M UTC')}",
        s["subtitle"],
    ))
    story.append(Spacer(1, 4))
    story.append(HRFlowable(width="100%", thickness=0.7, color=RULE))
    story.append(Spacer(1, 10))

    # ------------------------------------------------------------ overview
    mode = scan.get("mode", "differential")
    mode_text = (
        "Differential - the target was probed while idle and again while under load"
        if mode == "differential" else
        "Static - the target was probed while idle only; no load was generated"
    )
    ids = scan.get("identities") or []
    identity_text = (
        f"{len(ids)} accounts ({', '.join(ids)}) - responses compared between them"
        if len(ids) >= 2 else
        ("1 account - identity comparison not possible" if ids else "Anonymous - no accounts supplied")
    )

    meta = [
        ["Scan mode", mode_text],
        ["Accounts", identity_text],
        ["Requests sent", str(scan.get("probe_count", "-"))],
        ["Duration", f"{scan.get('duration_s', '-')} seconds"],
        ["Findings", f"{summary.get('total', 0)} "
                     f"({summary.get('static', 0)} on the idle target, "
                     f"{summary.get('differential', 0)} only visible under load)"],
    ]
    t = Table(meta, colWidths=[32 * mm, 140 * mm])
    t.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 8.8),
        ("TEXTCOLOR", (0, 0), (0, -1), MUTED),
        ("TEXTCOLOR", (1, 0), (1, -1), INK),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
    ]))
    story.append(t)
    story.append(Spacer(1, 10))

    # ------------------------------------------------- severity at a glance
    counts = [[
        Paragraph(f"<b>{by_sev.get(k, 0)}</b>", ParagraphStyle(
            f"c{k}", fontSize=15, leading=18, textColor=SEV_COLOUR[k], alignment=1))
        for k in SEV_ORDER
    ], [
        Paragraph(k.upper(), ParagraphStyle(
            f"cl{k}", fontSize=6.5, leading=9, textColor=MUTED, alignment=1))
        for k in SEV_ORDER
    ]]
    ct = Table(counts, colWidths=[34 * mm] * 5)
    ct.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.5, RULE),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, RULE),
        ("TOPPADDING", (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 7),
    ]))
    story.append(ct)
    story.append(Spacer(1, 12))

    # ------------------------------------------- confidence of the load phase
    evidence = scan.get("load_evidence")
    ratio = scan.get("stress_ratio")
    box_text = None
    effective = scan.get("stress_effective")
    if mode == "differential" and isinstance(evidence, dict) and evidence.get("verdict"):
        # Direct evidence, when the scan produced it. Response time is quoted
        # as a hint and never decides the statement.
        verdict = evidence["verdict"]
        effective = verdict == "demonstrated"
        head = {
            "demonstrated": "The load reached the target",
            "not_demonstrated": "The load did not reach the intended level",
            "unknown": "Whether the load reached the target could not be verified",
        }.get(verdict, "Load phase")
        latency = evidence.get("latency") or {}
        passes = evidence.get("loaded_passes")
        reason = str(evidence.get("reason", ""))
        detail = f"{_esc(reason[:1].upper() + reason[1:])}."
        if passes:
            detail += f" The probe suite was sent {passes} time{'s' if passes != 1 else ''} while the load was held."
        if latency.get("hint"):
            detail += f" Response time, as a hint only: {_esc(latency['hint'])}."
        note = "" if effective else (
            " Load-related checks that found nothing are therefore <b>inconclusive rather "
            "than negative</b>.")
        box_text = f"<b>{head}.</b> {detail}{note}"
    elif mode == "differential" and ratio is not None:
        head = ("The load phase did stress the target" if effective
                else "The load phase did not slow the target down")
        detail = (
            f"Median response time went from {scan.get('calm_median_ms', 0):.0f} ms when idle "
            f"to {scan.get('loaded_median_ms', 0):.0f} ms under load ({ratio}x)."
        )
        diff_count = summary.get("differential", 0)
        if effective:
            note = ""
        elif diff_count:
            # Latency is a proxy for pressure, not the definition of it. A
            # target whose fail-open is triggered by a concurrency counter
            # rather than by queueing will change behaviour without ever
            # slowing down, and saying "no load" here would contradict the
            # findings printed two pages later.
            note = (
                f" Response times did not rise, but {diff_count} finding"
                f"{'s' if diff_count != 1 else ''} appeared only during the load phase, "
                "so the concurrent traffic did reach the target and changed how it "
                "behaved. Load-related checks that found nothing remain inconclusive.")
        else:
            note = (
                " The load-related checks are therefore <b>inconclusive rather than "
                "negative</b>: this scan does not show that the target behaves correctly "
                "under load, because it was never genuinely placed under load.")
        box_text = f"<b>{head}.</b> {detail}{note}"
    if box_text:
        box = Table(
            [[Paragraph(box_text, s["body"])]],
            colWidths=[172 * mm],
        )
        box.setStyle(TableStyle([
            ("BOX", (0, 0), (-1, -1), 0.6,
             colors.HexColor("#1d7a4c") if effective else colors.HexColor("#b06a10")),
            ("BACKGROUND", (0, 0), (-1, -1),
             colors.HexColor("#eef8f2") if effective else colors.HexColor("#fdf4e7")),
            ("LEFTPADDING", (0, 0), (-1, -1), 9),
            ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(box)
        story.append(Spacer(1, 4))

    # --------------------------------------------------------- what was found
    story.append(Paragraph("Summary of findings", s["h2"]))
    if not findings:
        story.append(Paragraph(
            "No findings. Every check that ran returned a clean result.", s["body"]))
    else:
        rows = [[
            Paragraph("<b>Severity</b>", s["muted"]),
            Paragraph("<b>Finding</b>", s["muted"]),
            Paragraph("<b>OWASP</b>", s["muted"]),
            Paragraph("<b>Seen</b>", s["muted"]),
        ]]
        for f in findings:
            rows.append([
                Paragraph(
                    f"<font color='{_hex(SEV_COLOUR[f['severity']])}'>"
                    f"<b>{f['severity'].upper()}</b></font>", s["muted"]),
                Paragraph(_esc(f["title"]), s["muted"]),
                Paragraph(_esc(f.get("owasp", "-")), s["muted"]),
                Paragraph("under load" if f["check_type"] == "differential" else "idle",
                          s["muted"]),
            ])
        ft = Table(rows, colWidths=[20 * mm, 92 * mm, 42 * mm, 18 * mm], repeatRows=1)
        ft.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LINEBELOW", (0, 0), (-1, 0), 0.6, RULE),
            ("LINEBELOW", (0, 1), (-1, -2), 0.25, colors.HexColor("#eceff4")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ]))
        story.append(ft)

    # ------------------------------------------------------------- detail
    if findings:
        story.append(PageBreak())
        story.append(Paragraph("Findings in detail", s["h2"]))
        story.append(Paragraph(
            "Each finding explains what was observed, why it matters, and what to "
            "change. The evidence is the scanner's own record of the request and "
            "response that produced it.", s["muted"]))
        story.append(Spacer(1, 8))

        for i, f in enumerate(findings, 1):
            block: list[Any] = []
            sev = f["severity"]
            tag = " · only visible under load" if f["check_type"] == "differential" else ""
            block.append(Paragraph(
                f"<font color='{_hex(SEV_COLOUR[sev])}'><b>{sev.upper()}</b></font>"
                f" &nbsp; <b>{i}. {_esc(f['title'])}</b>", s["finding"]))
            block.append(Paragraph(
                f"{_esc(f.get('owasp', ''))}{tag}"
                + (f" · affects {f['occurrences']} endpoints" if f.get("occurrences", 1) > 1 else ""),
                s["muted"]))
            block.append(Spacer(1, 4))

            block.append(Paragraph("WHAT THIS MEANS", s["label"]))
            block.append(Paragraph(_esc(f.get("what", "")), s["body"]))
            block.append(Paragraph("WHY IT MATTERS", s["label"]))
            block.append(Paragraph(_esc(f.get("why", "")), s["body"]))
            block.append(Paragraph("HOW TO FIX IT", s["label"]))
            block.append(Paragraph(_esc(f.get("fix", "")), s["body"]))

            calm, loaded = f.get("calm"), f.get("loaded")
            if calm and loaded and "status" in calm:
                block.append(Paragraph("OBSERVED", s["label"]))
                cmp_t = Table([[
                    Paragraph(f"<b>Idle</b><br/>HTTP {calm['status']}<br/>"
                              f"<font size=7>{calm['elapsed_ms']} ms</font>", s["muted"]),
                    Paragraph("&#8594;", ParagraphStyle("a", fontSize=13, textColor=MUTED, alignment=1)),
                    Paragraph(f"<b>Under load</b><br/>HTTP {loaded['status']}<br/>"
                              f"<font size=7>{loaded['elapsed_ms']} ms</font>", s["muted"]),
                ]], colWidths=[45 * mm, 12 * mm, 45 * mm])
                cmp_t.setStyle(TableStyle([
                    ("BOX", (0, 0), (0, 0), 0.5, RULE),
                    ("BOX", (2, 0), (2, 0), 0.5, SEV_COLOUR.get(sev, RULE)),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]))
                block.append(cmp_t)
                rec = f.get("confirmed_by_recovery")
                if rec is not None:
                    block.append(Paragraph(
                        "Behaviour returned to normal once the load stopped, which "
                        "confirms the load caused it."
                        if rec else
                        "Behaviour did not return to normal after the load stopped, so "
                        "this is flagged for manual review rather than confirmed.",
                        s["muted"]))

            if f.get("evidence"):
                block.append(Paragraph("EVIDENCE", s["label"]))
                block.append(Paragraph(_esc(f["evidence"])[:700], s["mono"]))

            block.append(Spacer(1, 6))
            block.append(HRFlowable(width="100%", thickness=0.25, color=RULE))
            block.append(Spacer(1, 8))
            story.append(KeepTogether(block))

    # --------------------------------------------------------- scan limits
    story.append(Paragraph("What this scan did not cover", s["h2"]))
    limits = []
    if len(ids) < 2:
        limits.append(
            "Identity comparison was not performed. Supplying two accounts allows the "
            "same request to be made as different people, which detects one user "
            "reading another's data - a check that is impossible with a single account.")
    if mode != "differential":
        limits.append(
            "No load was generated, so the eight load-related checks did not run.")
    if not scan.get("audit_checked"):
        limits.append(
            "Whether security events stop being logged under load was not checked. "
            "That requires read access to the application's own log, which cannot be "
            "determined from outside.")
    limits.append(
        "Automated scanning cannot find business-logic flaws - a price that can be "
        "made negative, a workflow that can be completed out of order. Those require "
        "a human who understands what the application is for.")
    for l in limits:
        story.append(Paragraph(f"• {l}", s["body"]))
        story.append(Spacer(1, 3))

    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=0.5, color=RULE))
    story.append(Spacer(1, 5))
    story.append(Paragraph(
        "Generated by the Load, Performance &amp; Security Platform. Scanning was "
        "performed only against a target the operator confirmed they are authorised "
        "to test.", s["muted"]))

    doc.build(story)
    return buf.getvalue()
