"""
make_visuals.py  --  CodeAlpha Task 3 (Secure Coding Review)
============================================================

Regenerates the infographics and terminal-style captures in docs/ that are
embedded in README.md.

    pip install matplotlib pillow
    python make_visuals.py
"""

import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from PIL import Image, ImageDraw, ImageFont

DOCS = os.path.join(os.path.dirname(__file__), "docs")
os.makedirs(DOCS, exist_ok=True)

FONT_DIR = os.path.join(os.path.dirname(matplotlib.__file__), "mpl-data", "fonts", "ttf")
MONO = os.path.join(FONT_DIR, "DejaVuSansMono.ttf")
MONO_BOLD = os.path.join(FONT_DIR, "DejaVuSansMono-Bold.ttf")

# Security-console palette
BG = "#0d1117"
FG = "#c9d1d9"
RED = "#f85149"
ORANGE = "#db8a2a"
YELLOW = "#d6c106"
BLUE = "#58a6ff"
GREEN = "#3fb950"
GREY = "#6e7681"


# --------------------------------------------------------------------------- #
# 1. Severity distribution (donut)
# --------------------------------------------------------------------------- #
def severity_donut():
    labels = ["Critical", "High", "Medium", "Low"]
    counts = [4, 3, 2, 2]
    colors = [RED, ORANGE, YELLOW, BLUE]

    fig, ax = plt.subplots(figsize=(6, 6), facecolor=BG)
    wedges, _ = ax.pie(
        counts,
        colors=colors,
        startangle=90,
        counterclock=False,
        wedgeprops=dict(width=0.42, edgecolor=BG, linewidth=3),
    )
    ax.text(0, 0.12, "11", ha="center", va="center", color=FG, fontsize=46, fontweight="bold")
    ax.text(0, -0.22, "findings", ha="center", va="center", color=GREY, fontsize=15)

    legend = [f"{l}  ·  {c}" for l, c in zip(labels, counts)]
    ax.legend(
        wedges, legend, loc="center", bbox_to_anchor=(0.5, -0.08),
        ncol=4, frameon=False, labelcolor=FG, fontsize=11, handlelength=1.1,
    )
    ax.set_title("Findings by Severity", color=FG, fontsize=18, fontweight="bold", pad=18)
    fig.savefig(os.path.join(DOCS, "severity_chart.png"), dpi=130, facecolor=BG, bbox_inches="tight")
    plt.close(fig)


# --------------------------------------------------------------------------- #
# 2. Bandit: vulnerable vs secure (grouped bars)
# --------------------------------------------------------------------------- #
def bandit_comparison():
    cats = ["High", "Medium", "Low"]
    vuln = [4, 3, 4]
    secure = [0, 0, 3]  # only benign subprocess-import notes remain
    x = range(len(cats))
    w = 0.36

    fig, ax = plt.subplots(figsize=(7.5, 4.6), facecolor=BG)
    ax.set_facecolor(BG)
    b1 = ax.bar([i - w / 2 for i in x], vuln, w, label="vulnerable_app", color=RED)
    b2 = ax.bar([i + w / 2 for i in x], secure, w, label="secure_app", color=GREEN)
    for bars in (b1, b2):
        ax.bar_label(bars, color=FG, fontsize=11, padding=2)

    ax.set_xticks(list(x))
    ax.set_xticklabels(cats, color=FG, fontsize=12)
    ax.set_ylabel("Bandit issues", color=FG, fontsize=12)
    ax.set_title("Static Analysis: Before vs After", color=FG, fontsize=16, fontweight="bold", pad=14)
    ax.tick_params(colors=GREY)
    for s in ax.spines.values():
        s.set_color(GREY)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(frameon=False, labelcolor=FG, fontsize=11)
    fig.savefig(os.path.join(DOCS, "bandit_comparison.png"), dpi=130, facecolor=BG, bbox_inches="tight")
    plt.close(fig)


# --------------------------------------------------------------------------- #
# 3. OWASP Top 10 2021 coverage (horizontal bar)
# --------------------------------------------------------------------------- #
def owasp_coverage():
    cats = [
        "A01 Broken Access Control",
        "A02 Cryptographic Failures",
        "A03 Injection",
        "A05 Security Misconfiguration",
        "A08 Data Integrity Failures",
    ]
    counts = [3, 1, 3, 3, 1]
    fig, ax = plt.subplots(figsize=(8, 4.4), facecolor=BG)
    ax.set_facecolor(BG)
    bars = ax.barh(cats[::-1], counts[::-1], color=BLUE, height=0.6)
    ax.bar_label(bars, color=FG, fontsize=11, padding=4)
    ax.set_title("OWASP Top 10 (2021) Coverage", color=FG, fontsize=16, fontweight="bold", pad=14)
    ax.tick_params(colors=FG, labelsize=10)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_xticks([])
    fig.savefig(os.path.join(DOCS, "owasp_coverage.png"), dpi=130, facecolor=BG, bbox_inches="tight")
    plt.close(fig)


# --------------------------------------------------------------------------- #
# 4. Review workflow diagram
# --------------------------------------------------------------------------- #
def review_flow():
    steps = [("FIND", RED), ("DOCUMENT", ORANGE), ("FIX", BLUE), ("VERIFY", GREEN)]
    subs = ["manual + Bandit", "CWE / OWASP", "secure_app", "re-scan + tests"]
    fig, ax = plt.subplots(figsize=(10, 2.6), facecolor=BG)
    ax.set_facecolor(BG)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 2.6)
    ax.axis("off")
    xs = [1.0, 3.4, 5.8, 8.2]
    for (label, color), sub, x in zip(steps, subs, xs):
        box = FancyBboxPatch((x, 0.8), 1.6, 1.0, boxstyle="round,pad=0.06,rounding_size=0.12",
                             linewidth=2, edgecolor=color, facecolor=BG)
        ax.add_patch(box)
        ax.text(x + 0.8, 1.45, label, ha="center", va="center", color=color, fontsize=15, fontweight="bold")
        ax.text(x + 0.8, 1.05, sub, ha="center", va="center", color=GREY, fontsize=9.5)
    for x in xs[:-1]:
        ax.add_patch(FancyArrowPatch((x + 1.65, 1.3), (x + 2.35, 1.3),
                     arrowstyle="-|>", mutation_scale=18, color=FG, linewidth=1.6))
    ax.set_title("Secure Code Review Workflow", color=FG, fontsize=16, fontweight="bold", y=0.98)
    fig.savefig(os.path.join(DOCS, "review_flow.png"), dpi=130, facecolor=BG, bbox_inches="tight")
    plt.close(fig)


# --------------------------------------------------------------------------- #
# 5. Terminal-style captures (PIL)
# --------------------------------------------------------------------------- #
def terminal_image(filename, title, lines, width=860):
    pad, lh, top = 18, 22, 46
    height = top + len(lines) * lh + pad
    img = Image.new("RGB", (width, height), "#0b0e14")
    d = ImageDraw.Draw(img)
    font = ImageFont.truetype(MONO, 14)
    bold = ImageFont.truetype(MONO_BOLD, 14)

    # title bar + traffic lights
    d.rectangle([0, 0, width, 32], fill="#161b22")
    for i, c in enumerate(("#f85149", "#d6c106", "#3fb950")):
        d.ellipse([14 + i * 22, 11, 26 + i * 22, 23], fill=c)
    d.text((width / 2, 16), title, font=bold, fill="#8b949e", anchor="mm")

    color_map = {"$": "#58a6ff", "OK": "#3fb950", "FAIL": "#f85149",
                 ">>": "#f85149", "High": "#f85149", "Medium": "#db8a2a", "Low": "#58a6ff"}
    y = top
    for raw in lines:
        color = "#c9d1d9"
        f = font
        for key, c in color_map.items():
            if raw.lstrip().startswith(key):
                color, f = c, bold
                break
        if "True" in raw:
            color = "#3fb950"
        d.text((pad, y), raw, font=f, fill=color)
        y += lh
    img.save(os.path.join(DOCS, filename))


def terminal_demo():
    terminal_image(
        "terminal_attack.png",
        "Demonstrating the vulnerabilities  —  vulnerable_app",
        [
            "$ python -c \"...run SQLi + XSS proof-of-concept...\"",
            "",
            "SQLi bypass logs in as admin:        True",
            "Stored XSS rendered unescaped:       True",
            "",
            "# username = admin' --   password = (anything)  ->  logged in",
            "# note body = <script>alert(1)</script>        ->  script runs",
        ],
    )
    terminal_image(
        "terminal_secure.png",
        "Same attacks against the hardened build  —  secure_app",
        [
            "$ python -c \"...same attacks, hardened app...\"",
            "",
            "bad login status:                    401",
            "good login ok, shows admin:          True",
            "xss escaped (<script> -> &lt;...):   True",
            "sqli blocked (401):                  True",
        ],
    )
    terminal_image(
        "terminal_bandit.png",
        "Static analysis  —  bandit -r vulnerable_app/",
        [
            "$ bandit -r vulnerable_app/",
            "",
            ">> B324  Use of weak MD5 hash for security        High",
            ">> B602  subprocess call with shell=True          High",
            ">> B201  Flask app run with debug=True            High",
            ">> B608  Possible SQL injection (string-built)    Medium",
            ">> B301  pickle.loads of untrusted data           Medium",
            ">> B105  Possible hardcoded password              Low",
        ],
        width=820,
    )


if __name__ == "__main__":
    severity_donut()
    bandit_comparison()
    owasp_coverage()
    review_flow()
    terminal_demo()
    print("Wrote visuals to", DOCS)
