# rules2diagram

A tiny utility that turns a CSV of firewall rules into an interactive network diagram you can explore in a web browser.

## Quick start

1.  **Install** – the script only needs Python 3. It uses the standard library, so no extra packages are required.
2.  **Run** – point the script at your CSV and tell it which columns contain the source zone, destination zone and the action (allow/deny):
    ```bash
    python generic_csv_to_network.py path/to/rules.csv \
        --source SourceColumn \
        --destination DestinationColumn \
        --action ActionColumn
    ```
    The output is written to a `web/` folder.
3.  **View** – open `web/index.html` in your browser. You’ll see a graph where zones are nodes and policies are edges. Click a node or edge to see details.

## Options

-   `--outdir <folder>` – where to place the generated HTML (default: `web`).
-   `--include-disabled` – include rules that start with `[disabled]`.

## What it does

-   Detects the delimiter used for multi‑zone entries.
-   Groups policies by source/destination pair and counts allow/deny actions.
-   Generates a self‑contained HTML page with Cytoscape.js for interactive visualisation.

## Use case: Security Audits

Visualizing firewall policies can significantly aid security audits by providing a clear, interactive overview of network access rules. Auditors can quickly:

-   **Identify policy conflicts:** Easily spot rules that might contradict each other or create unintended access paths.
-   **Detect anomalies:** Pinpoint unusual or overly permissive rules that could pose a security risk.
-   **Understand network segmentation:** Gain a quick understanding of how different network zones are isolated or connected.
-   **Communicate findings:** Use the interactive diagram to clearly demonstrate policy issues to stakeholders, making audit reports more impactful and easier to understand.

That’s it – no configuration files, no database, just a CSV and a browser.
