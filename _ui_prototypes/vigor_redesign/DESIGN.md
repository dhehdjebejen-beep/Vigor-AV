# Iteration 129: two independent design studies

These offline prototypes use synthetic data and leave the working WPF shell intact.

| Direction | Palette | Typography | Structure |
| --- | --- | --- | --- |
| Blue workspace | Canvas #edf2fa; paper #ffffff; ink #172d50; blue #214fc4; muted #536581; line #cdd8e9 | Bahnschrift display; Segoe UI controls | Left navigation, broad scan workspace, compact review sidebar |
| Violet desk | Canvas #161a27; surface #22283b; ink #f2f1fa; violet #c6b7ff; muted #b3b7ca; line #40475e | Georgia display; Segoe UI controls | Horizontal navigation, asymmetric desk, stacked scan options and review ledger |

Blue: `[ rail ][ scan chooser ][ last check ]`

Violet: `[ brand                   navigation ]`
`[ title + stacked scan chooser ][ review ledger ]`

The first draft used identical card grids. Before implementation, the violet
direction was revised to a horizontal shell and stacked choices so the variants
differ structurally, not only by color. The memorable device in blue is the
spacious scan chooser; in violet it is the quiet, large serif headline. No
invented safety percentages, threat confirmations or automatic remediation.

Both include a cancellable scan simulation, result review, active network search,
explicit IP-log download, a vault evidence dialog and three settings cards.
All network peers are documentation addresses. No files are scanned or restored,
no network requests occur, and no logs are written until the download button is
clicked. Forms have labels, controls have keyboard focus, updates use a live
region, navigation/filter state is in the URL, and layouts reflow on mobile.

Build: `python _ui_prototypes/vigor_redesign/build_prototypes.py`.
Each generated HTML file contains all its CSS and JavaScript and opens directly.
The accompanying browser test renders the PNG previews and verifies interactions.
