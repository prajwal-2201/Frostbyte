import os
import json
from datetime import datetime, timezone
from jinja2 import Template

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WAIF Enterprise Forensic Report</title>
    <!-- Google Fonts -->
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <!-- Chart.js CDN -->
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <!-- Vis.js standalone for network visualization -->
    <script type="text/javascript" src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
    <style>
        :root {
            --bg-color: #0b0f19;
            --card-bg: rgba(22, 28, 45, 0.7);
            --border-color: rgba(255, 255, 255, 0.08);
            --text-color: #f3f4f6;
            --text-muted: #9ca3af;
            --primary: #6366f1;
            --primary-hover: #4f46e5;
            --accent: #10b981;
            --warning: #f59e0b;
            --danger: #ef4444;
            --info: #3b82f6;
            --font-main: 'Inter', sans-serif;
            --font-mono: 'JetBrains Mono', monospace;
        }

        [data-theme="light"] {
            --bg-color: #f8fafc;
            --card-bg: rgba(255, 255, 255, 0.85);
            --border-color: rgba(0, 0, 0, 0.06);
            --text-color: #1e293b;
            --text-muted: #64748b;
            --primary: #4f46e5;
            --primary-hover: #4338ca;
            --accent: #059669;
            --warning: #d97706;
            --danger: #dc2626;
            --info: #2563eb;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            transition: background-color 0.2s, border-color 0.2s;
        }

        body {
            font-family: var(--font-main);
            background-color: var(--bg-color);
            color: var(--text-color);
            padding: 2rem;
            min-height: 100vh;
            line-height: 1.5;
        }

        /* Glassmorphism containers */
        .glass-card {
            background: var(--card-bg);
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
            box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.2);
        }

        /* Header UI */
        header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 2rem;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 1.5rem;
        }

        .logo-section h1 {
            font-size: 2rem;
            font-weight: 700;
            letter-spacing: -0.025em;
            background: linear-gradient(to right, #6366f1, #a855f7);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        .logo-section p {
            color: var(--text-muted);
            margin-top: 0.25rem;
        }

        .header-actions {
            display: flex;
            gap: 1rem;
            align-items: center;
        }

        /* Button design */
        .btn {
            background-color: var(--primary);
            color: white;
            border: none;
            padding: 0.6rem 1.2rem;
            border-radius: 6px;
            font-weight: 500;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            font-family: var(--font-main);
        }

        .btn:hover {
            background-color: var(--primary-hover);
        }

        .btn-secondary {
            background-color: transparent;
            border: 1px solid var(--border-color);
            color: var(--text-color);
        }

        .btn-secondary:hover {
            background-color: rgba(255, 255, 255, 0.05);
        }

        /* Summary Stats Cards Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }

        .stat-card {
            display: flex;
            flex-direction: column;
            justify-content: center;
        }

        .stat-val {
            font-size: 2.25rem;
            font-weight: 700;
            color: var(--primary);
            margin-top: 0.5rem;
        }

        .stat-lbl {
            color: var(--text-muted);
            font-size: 0.875rem;
            font-weight: 500;
        }

        /* Tab layouts */
        .tabs {
            display: flex;
            gap: 0.5rem;
            margin-bottom: 1.5rem;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 0.5rem;
        }

        .tab-btn {
            background: transparent;
            border: none;
            color: var(--text-muted);
            padding: 0.5rem 1rem;
            font-weight: 600;
            cursor: pointer;
            border-radius: 6px;
        }

        .tab-btn.active {
            color: var(--text-color);
            background-color: rgba(99, 102, 241, 0.15);
            border: 1px solid rgba(99, 102, 241, 0.3);
        }

        /* Tables and Timelines */
        .timeline-controls {
            display: flex;
            flex-wrap: wrap;
            gap: 1rem;
            margin-bottom: 1.5rem;
        }

        .filter-input {
            background-color: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--border-color);
            color: var(--text-color);
            padding: 0.6rem 1rem;
            border-radius: 6px;
            outline: none;
            flex-grow: 1;
            min-width: 200px;
        }

        .filter-input:focus {
            border-color: var(--primary);
        }

        .source-filters {
            display: flex;
            gap: 0.5rem;
            flex-wrap: wrap;
        }

        .source-badge-filter {
            cursor: pointer;
            padding: 0.4rem 0.8rem;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 600;
            border: 1px solid var(--border-color);
            background-color: rgba(255, 255, 255, 0.05);
            color: var(--text-muted);
        }

        .source-badge-filter.active {
            background-color: var(--primary);
            color: white;
            border-color: var(--primary);
        }

        .table-wrapper {
            overflow-x: auto;
            max-height: 600px;
            overflow-y: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
        }

        th {
            background-color: rgba(0, 0, 0, 0.2);
            padding: 1rem;
            font-weight: 600;
            border-bottom: 2px solid var(--border-color);
            position: sticky;
            top: 0;
            z-index: 10;
        }

        td {
            padding: 1rem;
            border-bottom: 1px solid var(--border-color);
            font-size: 0.875rem;
        }

        tr:hover td {
            background-color: rgba(255, 255, 255, 0.02);
        }

        /* Badges for timeline sources */
        .badge {
            display: inline-block;
            padding: 0.25rem 0.5rem;
            border-radius: 4px;
            font-size: 0.75rem;
            font-weight: 600;
            text-align: center;
        }

        .badge-prefetch { background-color: rgba(168, 85, 247, 0.2); color: #c084fc; border: 1px solid rgba(168, 85, 247, 0.4); }
        .badge-lnk { background-color: rgba(236, 72, 153, 0.2); color: #f472b6; border: 1px solid rgba(236, 72, 153, 0.4); }
        .badge-jumplist { background-color: rgba(244, 63, 94, 0.2); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.4); }
        .badge-shimcache { background-color: rgba(59, 130, 246, 0.2); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.4); }
        .badge-amcache { background-color: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }
        .badge-registry { background-color: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
        .badge-event { background-color: rgba(59, 130, 246, 0.2); color: #60a5fa; border: 1px solid rgba(59, 130, 246, 0.4); }

        .time-col {
            font-family: var(--font-mono);
            white-space: nowrap;
        }

        /* Program Profiles Explorer Card View */
        .profiles-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
            gap: 1.5rem;
        }

        .profile-card {
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 1.25rem;
            background-color: rgba(255, 255, 255, 0.02);
            position: relative;
            cursor: pointer;
        }

        .profile-card:hover {
            transform: translateY(-2px);
            border-color: var(--primary);
            box-shadow: 0 4px 20px rgba(99, 102, 241, 0.15);
        }

        .profile-card-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            margin-bottom: 0.75rem;
        }

        .profile-card-title {
            font-weight: 600;
            font-size: 1.125rem;
            color: var(--text-color);
            word-break: break-all;
        }

        .profile-path {
            font-size: 0.75rem;
            color: var(--text-muted);
            font-family: var(--font-mono);
            margin-bottom: 1rem;
            word-break: break-all;
            max-height: 40px;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .profile-stat-row {
            display: flex;
            justify-content: space-between;
            font-size: 0.8125rem;
            margin-bottom: 0.5rem;
            border-bottom: 1px dashed rgba(255, 255, 255, 0.03);
            padding-bottom: 0.25rem;
        }

        .profile-sources {
            margin-top: 1rem;
            display: flex;
            flex-wrap: wrap;
            gap: 0.25rem;
        }

        .profile-source-tag {
            font-size: 0.625rem;
            padding: 0.15rem 0.4rem;
            border-radius: 3px;
            background-color: rgba(255, 255, 255, 0.05);
            color: var(--text-muted);
            border: 1px solid var(--border-color);
        }

        .profile-source-tag.active {
            background-color: rgba(99, 102, 241, 0.2);
            color: #a5b4fc;
            border-color: rgba(99, 102, 241, 0.3);
        }

        .confidence-badge {
            font-size: 0.75rem;
            font-weight: 700;
            border-radius: 9999px;
            padding: 0.2rem 0.6rem;
        }

        .conf-low { background-color: rgba(239, 68, 68, 0.15); color: #fca5a5; }
        .conf-med { background-color: rgba(245, 158, 11, 0.15); color: #fde047; }
        .conf-high { background-color: rgba(16, 185, 129, 0.15); color: #86efac; }

        /* Anomaly alert banners */
        .anomaly-card {
            border-left: 4px solid var(--danger);
            background-color: rgba(239, 68, 68, 0.04);
            margin-bottom: 1rem;
            padding: 1rem;
            border-radius: 0 8px 8px 0;
            display: flex;
            align-items: flex-start;
            gap: 1rem;
            border-top: 1px solid var(--border-color);
            border-bottom: 1px solid var(--border-color);
            border-right: 1px solid var(--border-color);
        }

        .anomaly-card.severity-Critical {
            border-left-color: #ef4444;
            background-color: rgba(239, 68, 68, 0.06);
        }

        .anomaly-card.severity-High {
            border-left-color: #f59e0b;
            background-color: rgba(245, 158, 11, 0.06);
        }

        .anomaly-card.severity-Medium {
            border-left-color: #3b82f6;
            background-color: rgba(59, 130, 246, 0.06);
        }

        .anomaly-card.severity-Low {
            border-left-color: #10b981;
            background-color: rgba(16, 185, 129, 0.06);
        }

        .anomaly-badge {
            font-size: 0.6875rem;
            text-transform: uppercase;
            font-weight: 700;
            padding: 0.15rem 0.4rem;
            border-radius: 3px;
        }

        .ab-Critical { background-color: #ef4444; color: white; }
        .ab-High { background-color: #f59e0b; color: black; }
        .ab-Medium { background-color: #3b82f6; color: white; }
        .ab-Low { background-color: #10b981; color: white; }

        .anomaly-title {
            font-weight: 600;
            margin-bottom: 0.25rem;
        }

        .anomaly-desc {
            font-size: 0.875rem;
            color: var(--text-muted);
        }

        /* Modal detail styling */
        .modal {
            display: none;
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background-color: rgba(0, 0, 0, 0.7);
            z-index: 1000;
            align-items: center;
            justify-content: center;
            backdrop-filter: blur(8px);
        }

        .modal-content {
            background-color: #111827;
            border: 1px solid var(--border-color);
            border-radius: 12px;
            width: 90%;
            max-width: 700px;
            max-height: 80vh;
            overflow-y: auto;
            padding: 2rem;
            position: relative;
        }

        [data-theme="light"] .modal-content {
            background-color: #ffffff;
        }

        .close-modal {
            position: absolute;
            top: 1rem;
            right: 1rem;
            font-size: 1.5rem;
            cursor: pointer;
            color: var(--text-muted);
            border: none;
            background: transparent;
        }

        /* Charts section */
        .charts-row {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }

        .chart-container {
            position: relative;
            height: 280px;
            width: 100%;
        }

        .tab-content {
            display: none;
        }

        .tab-content.active {
            display: block;
        }

        /* Network Visualizer wrapper */
        #network-vis {
            width: 100%;
            height: 600px;
            border: 1px solid var(--border-color);
            border-radius: 8px;
            background-color: rgba(0, 0, 0, 0.2);
            margin-top: 1rem;
        }

        /* Tree Explorer Styling */
        .tree-root {
            list-style: none;
            padding-left: 0;
            font-family: var(--font-mono);
            font-size: 0.9rem;
        }

        .tree-node {
            margin: 0.25rem 0;
            padding-left: 1.5rem;
            position: relative;
            cursor: pointer;
        }

        .tree-node::before {
            content: '';
            position: absolute;
            left: 0.5rem;
            top: 0;
            bottom: 0;
            border-left: 1px dashed var(--border-color);
        }

        .tree-folder {
            font-weight: 600;
            color: var(--primary);
        }

        .tree-file {
            color: var(--text-color);
        }

        .tree-toggle {
            cursor: pointer;
            user-select: none;
            font-weight: bold;
            display: inline-block;
            margin-right: 0.25rem;
            color: var(--text-muted);
        }
    </style>
</head>
<body data-theme="dark">

    <header>
        <div class="logo-section">
            <h1>WAIF Enterprise Forensic Report</h1>
            <p>Generated on {{ generation_time }} • Analyzed Timeline: {{ timeline_start }} to {{ timeline_end }}</p>
        </div>
        <div class="header-actions">
            <button class="btn btn-secondary" onclick="toggleTheme()">🌓 Toggle Theme</button>
            <button class="btn" onclick="exportData()">💾 Export JSON</button>
        </div>
    </header>

    <!-- Stats Grid -->
    <div class="stats-grid">
        <div class="glass-card stat-card">
            <span class="stat-lbl">Total Timeline Events</span>
            <span class="stat-val">{{ total_events }}</span>
        </div>
        <div class="glass-card stat-card">
            <span class="stat-lbl">Profiled Executables</span>
            <span class="stat-val">{{ total_profiles }}</span>
        </div>
        <div class="glass-card stat-card">
            <span class="stat-lbl">Detected Anomalies</span>
            <span class="stat-val" style="color: var(--danger)">{{ total_anomalies }}</span>
        </div>
        <div class="glass-card stat-card">
            <span class="stat-lbl">Active Logon Users</span>
            <span class="stat-val" style="color: var(--warning)">{{ active_logons | length }}</span>
        </div>
        <div class="glass-card stat-card">
            <span class="stat-lbl">Correlated Sources</span>
            <span class="stat-val" style="color: var(--accent)">{{ total_sources }}</span>
        </div>
    </div>

    <!-- Main Navigation Tabs -->
    <div class="tabs">
        <button class="tab-btn active" onclick="switchTab('tab-timeline')">📅 Event Timeline</button>
        <button class="tab-btn" onclick="switchTab('tab-network')">🕸️ Interactive Graph</button>
        <button class="tab-btn" onclick="switchTab('tab-profiles')">💻 Program Profiles</button>
        <button class="tab-btn" onclick="switchTab('tab-tree')">📂 Tree Explorer</button>
        <button class="tab-btn" onclick="switchTab('tab-anomalies')">⚠️ Anomalies ({{ total_anomalies }})</button>
        <button class="tab-btn" onclick="switchTab('tab-charts')">📊 Chart Analytics</button>
    </div>

    <!-- TAB: TIMELINE -->
    <div id="tab-timeline" class="tab-content active">
        <div class="glass-card">
            <div class="timeline-controls">
                <input type="text" id="timeline-search" class="filter-input" placeholder="Search by program name, path, or action..." oninput="filterTimeline()">
                <div class="source-filters">
                    <span class="source-badge-filter active" data-source="ALL" onclick="filterBySource('ALL')">ALL</span>
                    <span class="source-badge-filter" data-source="Prefetch" onclick="filterBySource('Prefetch')">Prefetch</span>
                    <span class="source-badge-filter" data-source="LNK File" onclick="filterBySource('LNK File')">LNK</span>
                    <span class="source-badge-filter" data-source="Jump List" onclick="filterBySource('Jump List')">JumpList</span>
                    <span class="source-badge-filter" data-source="Shimcache" onclick="filterBySource('Shimcache')">Shimcache</span>
                    <span class="source-badge-filter" data-source="Amcache" onclick="filterBySource('Amcache')">Amcache</span>
                    <span class="source-badge-filter" data-source="Registry" onclick="filterBySource('Registry')">Registry MRU/Bags</span>
                    <span class="source-badge-filter" data-source="Event Log" onclick="filterBySource('Event Log')">Event Logs</span>
                </div>
            </div>

            <div class="table-wrapper">
                <table id="timeline-table">
                    <thead>
                        <tr>
                            <th style="width: 22%">Timestamp (UTC)</th>
                            <th style="width: 12%">Artifact Source</th>
                            <th style="width: 15%">Program/Target</th>
                            <th style="width: 25%">Action / Event</th>
                            <th style="width: 26%">Additional Forensic Data</th>
                        </tr>
                    </thead>
                    <tbody id="timeline-body">
                        {% for event in timeline %}
                        <tr data-source="{{ event.source }}" data-search="{{ event.name.lower() }} {{ event.path.lower() }} {{ event.action.lower() }} {{ event.details.lower() }}">
                            <td class="time-col">{{ event.timestamp }}</td>
                            <td>
                                <span class="badge badge-{{ 'prefetch' if 'Prefetch' in event.source else ('lnk' if 'LNK' in event.source else ('jumplist' if 'Jump' in event.source else ('shimcache' if 'Shim' in event.source else ('amcache' if 'Amcache' in event.source else ('event' if 'Event' in event.source else 'registry'))))) }}">
                                    {{ event.source }}
                                </span>
                            </td>
                            <td style="font-weight: 500;">{{ event.name }}</td>
                            <td>{{ event.action }}</td>
                            <td style="color: var(--text-muted); font-size: 0.8rem;">{{ event.details }}</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <!-- TAB: INTERACTIVE NETWORK GRAPH -->
    <div id="tab-network" class="tab-content">
        <div class="glass-card">
            <h3>DFIR Interactive Forensic Network Link Graph</h3>
            <p style="color: var(--text-muted); font-size: 0.85rem; margin-top: 0.25rem;">
                This graph maps the physical and logical relationships. Nodes are color-coded: **Indigo** (processes), **Emerald** (file paths), **Amber** (users), **Red** (hosts), **Purple** (sources). Drag nodes to reposition; use scrollwheel to zoom. Click a node to view properties.
            </p>
            <div id="network-vis"></div>
        </div>
    </div>

    <!-- TAB: PROGRAM PROFILES -->
    <div id="tab-profiles" class="tab-content">
        <div class="timeline-controls" style="margin-bottom: 1.5rem;">
            <input type="text" id="profile-search" class="filter-input" placeholder="Search profiled applications by name, publisher, path or hash..." oninput="filterProfiles()">
        </div>
        <div class="profiles-grid" id="profiles-container">
            {% for key, profile in profiles.items() %}
            <div class="glass-card profile-card" onclick="openProfileModal({{ profile | tojson | forceescape }})" data-search="{{ profile.name.lower() }} {{ profile.amcache_publisher.lower() }} {{ profile.amcache_sha1.lower() }} {{ profile.best_path.lower() }}">
                <div class="profile-card-header">
                    <span class="profile-card-title">{{ profile.name }}</span>
                    <span class="confidence-badge conf-{{ 'high' if profile.evidence_score >= 4 else ('med' if profile.evidence_score >= 2 else 'low') }}">
                        Conf: {{ profile.evidence_score }}/6
                    </span>
                </div>
                <div class="profile-path" title="{{ profile.best_path }}">{{ profile.best_path }}</div>
                
                <div class="profile-stat-row">
                    <span>Prefetch Runs</span>
                    <span style="font-weight: 600;">{{ profile.prefetch_run_count }}</span>
                </div>
                <div class="profile-stat-row">
                    <span>UserAssist Runs</span>
                    <span style="font-weight: 600;">{{ profile.userassist_run_count }}</span>
                </div>
                <div class="profile-stat-row">
                    <span>Publisher</span>
                    <span style="color: var(--text-muted);">{{ profile.amcache_publisher or 'Unknown' }}</span>
                </div>
                <div class="profile-stat-row">
                    <span>SHA-1 Hash</span>
                    <span style="font-family: var(--font-mono); font-size: 0.75rem;">{{ profile.amcache_sha1[:10] if profile.amcache_sha1 else 'N/A' }}...</span>
                </div>

                <div class="profile-sources">
                    {% for src in ['Prefetch', 'LNK File', 'Jump List', 'Shimcache', 'Amcache', 'UserAssist'] %}
                    <span class="profile-source-tag {{ 'active' if src in profile.sources_present else '' }}">{{ src }}</span>
                    {% endfor %}
                </div>
            </div>
            {% endfor %}
        </div>
    </div>

    <!-- TAB: TREE EXPLORER -->
    <div id="tab-tree" class="tab-content">
        <div class="glass-card">
            <h3>Folder & File System Tree Explorer</h3>
            <p style="color: var(--text-muted); font-size: 0.85rem; margin-bottom: 1.5rem;">
                Collapsible tree structure of all directory paths processed by WAIF (LNK targets, Amcache paths, Event Logs, Prefetch folders, and Shellbags). Click folder arrows to toggle nodes.
            </p>
            <ul id="tree-container" class="tree-root"></ul>
        </div>
    </div>

    <!-- TAB: ANOMALIES -->
    <div id="tab-anomalies" class="tab-content">
        <div class="glass-card">
            <h2 style="margin-bottom: 1rem;">Suspicious Forensic Activity Alerts</h2>
            <div id="anomalies-list">
                {% if not anomalies %}
                <p style="color: var(--text-muted); text-align: center; padding: 2rem;">No suspicious anomalies detected in this artifact set.</p>
                {% endif %}
                {% for anomaly in anomalies %}
                <div class="anomaly-card severity-{{ anomaly.severity }}">
                    <span class="anomaly-badge ab-{{ anomaly.severity }}">{{ anomaly.severity }}</span>
                    <div>
                        <div class="anomaly-title">{{ anomaly.category }} - {{ anomaly.program }}</div>
                        <div class="anomaly-desc">{{ anomaly.description }}</div>
                        <div style="font-size: 0.75rem; margin-top: 0.5rem; color: var(--text-muted);">
                            Evidence Confidence Score: {{ anomaly.evidence_score }}/6 sources
                        </div>
                    </div>
                </div>
                {% endfor %}
            </div>
        </div>
    </div>

    <!-- TAB: CHARTS -->
    <div id="tab-charts" class="tab-content">
        <div class="charts-row">
            <div class="glass-card">
                <h3>Forensic Source Distribution</h3>
                <div class="chart-container">
                    <canvas id="sourceChart"></canvas>
                </div>
            </div>
            <div class="glass-card">
                <h3>Top Executed Programs</h3>
                <div class="chart-container">
                    <canvas id="execsChart"></canvas>
                </div>
            </div>
        </div>
        <div class="charts-row">
            <div class="glass-card" style="grid-column: span 2;">
                <h3>Timeline Activity Density</h3>
                <div class="chart-container" style="height: 320px;">
                    <canvas id="timelineChart"></canvas>
                </div>
            </div>
        </div>
    </div>

    <!-- Interactive Program Profile Modal -->
    <div class="modal" id="profileModal" onclick="closeProfileModal(event)">
        <div class="modal-content" onclick="event.stopPropagation()">
            <button class="close-modal" onclick="document.getElementById('profileModal').style.display = 'none'">&times;</button>
            <h2 id="modal-title" style="margin-bottom: 1rem; border-bottom: 1px solid var(--border-color); padding-bottom: 0.5rem;"></h2>
            
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 1.5rem;">
                <div>
                    <h4 style="color: var(--primary); margin-bottom: 0.5rem;">Artifact Evidence Presence</h4>
                    <ul id="modal-presence-list" style="list-style: none;"></ul>
                </div>
                <div>
                    <h4 style="color: var(--primary); margin-bottom: 0.5rem;">Execution Counts</h4>
                    <p>Prefetch Run Count: <strong id="modal-pf-count"></strong></p>
                    <p>UserAssist Run Count: <strong id="modal-ua-count"></strong></p>
                </div>
            </div>

            <div style="margin-bottom: 1.5rem;">
                <h4 style="color: var(--primary); margin-bottom: 0.5rem;">Metadata & Registry Records</h4>
                <p>Publisher: <span id="modal-publisher" style="color: var(--text-muted);"></span></p>
                <p>SHA-1 Hash: <span id="modal-sha1" style="font-family: var(--font-mono); font-size: 0.85rem;"></span></p>
                <p>File Size: <span id="modal-size"></span> bytes</p>
            </div>

            <div style="margin-bottom: 1.5rem;">
                <h4 style="color: var(--primary); margin-bottom: 0.5rem;">Resolved File Paths</h4>
                <ul id="modal-paths-list" style="font-family: var(--font-mono); font-size: 0.8rem; list-style: square; padding-left: 1.5rem; word-break: break-all;"></ul>
            </div>

            <div>
                <h4 style="color: var(--primary); margin-bottom: 0.5rem;">Key Event Timestamps</h4>
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0.5rem; font-size: 0.85rem;" id="modal-timestamps"></div>
            </div>
        </div>
    </div>

    <!-- UI Logic Script -->
    <script>
        const timelineEvents = {{ timeline | tojson }};
        const programProfiles = {{ profiles | tojson }};
        const activeLogonsList = {{ active_logons | tojson }};

        // Theme toggler
        function toggleTheme() {
            const body = document.body;
            const currentTheme = body.getAttribute('data-theme');
            if (currentTheme === 'dark') {
                body.setAttribute('data-theme', 'light');
            } else {
                body.setAttribute('data-theme', 'dark');
            }
        }

        // Tab switcher
        function switchTab(tabId) {
            document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
            document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
            
            document.getElementById(tabId).classList.add('active');
            
            const activeBtn = Array.from(document.querySelectorAll('.tab-btn')).find(btn => 
                btn.getAttribute('onclick').includes(tabId)
            );
            if (activeBtn) activeBtn.classList.add('active');

            if (tabId === 'tab-network') {
                renderNetworkGraph();
            }
        }

        // Timeline searching
        let currentSourceFilter = 'ALL';
        function filterTimeline() {
            const query = document.getElementById('timeline-search').value.toLowerCase();
            const rows = document.querySelectorAll('#timeline-body tr');
            
            rows.forEach(row => {
                const searchContent = row.getAttribute('data-search');
                const rowSource = row.getAttribute('data-source');
                
                const matchesQuery = searchContent.includes(query);
                
                let matchesSource = false;
                if (currentSourceFilter === 'ALL') {
                    matchesSource = true;
                } else if (currentSourceFilter === 'Event Log') {
                    matchesSource = rowSource.includes('Event Log');
                } else if (currentSourceFilter === 'Registry') {
                    matchesSource = rowSource.includes('Registry') && !rowSource.includes('UserAssist');
                } else {
                    matchesSource = rowSource.includes(currentSourceFilter);
                }
                
                if (matchesQuery && matchesSource) {
                    row.style.display = '';
                } else {
                    row.style.display = 'none';
                }
            });
        }

        function filterBySource(sourceName) {
            currentSourceFilter = sourceName;
            document.querySelectorAll('.source-badge-filter').forEach(el => {
                if (el.getAttribute('data-source') === sourceName) {
                    el.classList.add('active');
                } else {
                    el.classList.remove('active');
                }
            });
            filterTimeline();
        }

        // Program Profiles Searching
        function filterProfiles() {
            const query = document.getElementById('profile-search').value.toLowerCase();
            const cards = document.querySelectorAll('#profiles-container .profile-card');
            
            cards.forEach(card => {
                const searchContent = card.getAttribute('data-search');
                if (searchContent.includes(query)) {
                    card.style.display = '';
                } else {
                    card.style.display = 'none';
                }
            });
        }

        // Modal detail rendering
        function openProfileModal(profile) {
            document.getElementById('modal-title').innerText = profile.name;
            document.getElementById('modal-pf-count').innerText = profile.prefetch_run_count;
            document.getElementById('modal-ua-count').innerText = profile.userassist_run_count;
            document.getElementById('modal-publisher').innerText = profile.amcache_publisher || 'Not recorded';
            document.getElementById('modal-sha1').innerText = profile.amcache_sha1 || 'N/A';
            document.getElementById('modal-size').innerText = profile.file_size ? profile.file_size.toLocaleString() : '0';
            
            // Render paths list
            const pathsList = document.getElementById('modal-paths-list');
            pathsList.innerHTML = '';
            profile.paths.forEach(p => {
                const li = document.createElement('li');
                li.innerText = p;
                pathsList.appendChild(li);
            });

            // Render Presence checks
            const presenceList = document.getElementById('modal-presence-list');
            presenceList.innerHTML = '';
            const allSources = ['Prefetch', 'LNK File', 'Jump List', 'Shimcache', 'Amcache', 'UserAssist'];
            allSources.forEach(src => {
                const li = document.createElement('li');
                const present = profile.sources_present.includes(src);
                li.innerHTML = (present ? '✅' : '❌') + ' ' + src;
                li.style.color = present ? 'var(--accent)' : 'var(--text-muted)';
                presenceList.appendChild(li);
            });

            // Render timestamps
            const tsDiv = document.getElementById('modal-timestamps');
            tsDiv.innerHTML = '';
            
            const timeEntries = [
                { lbl: 'Prefetch Last Run', val: profile.prefetch_last_run },
                { lbl: 'UserAssist Last Run', val: profile.userassist_last_run },
                { lbl: 'LNK Created Time', val: profile.lnk_creation_time },
                { lbl: 'LNK Modified Time', val: profile.lnk_modification_time },
                { lbl: 'Shimcache Timestamp', val: profile.shimcache_last_modified },
                { lbl: 'Amcache Registered', val: profile.amcache_last_written }
            ];

            timeEntries.forEach(item => {
                const labelSpan = document.createElement('span');
                labelSpan.innerText = item.lbl + ':';
                labelSpan.style.color = 'var(--text-muted)';
                
                const valSpan = document.createElement('span');
                valSpan.innerText = item.val ? new Date(item.val).toISOString().replace('T', ' ').substring(0, 19) + ' UTC' : 'None';
                valSpan.style.fontWeight = item.val ? '600' : '400';
                valSpan.style.fontFamily = 'var(--font-mono)';

                tsDiv.appendChild(labelSpan);
                tsDiv.appendChild(valSpan);
            });

            document.getElementById('profileModal').style.display = 'flex';
        }

        function closeProfileModal(e) {
            if (e.target.id === 'profileModal') {
                document.getElementById('profileModal').style.display = 'none';
            }
        }

        // Export data
        function exportData() {
            const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify({
                generation_time: "{{ generation_time }}",
                total_events: {{ total_events }},
                timeline: timelineEvents,
                profiles: programProfiles,
                active_logons: activeLogonsList
            }, null, 2));
            const downloadAnchor = document.createElement('a');
            downloadAnchor.setAttribute("href", dataStr);
            downloadAnchor.setAttribute("download", "forensic_correlation_report.json");
            document.body.appendChild(downloadAnchor);
            downloadAnchor.click();
            downloadAnchor.remove();
        }

        // Render Vis.js Network Graph
        let networkInstance = null;
        function renderNetworkGraph() {
            if (networkInstance !== null) return; // Already rendered

            const nodes = [];
            const edges = [];
            const addedNodes = new Set();

            // Add Host Node
            nodes.push({ id: 'host_local', label: 'Local Windows Host', group: 'host', size: 30 });
            addedNodes.add('host_local');

            // Add Active Users
            activeLogonsList.forEach(user => {
                const userId = 'user_' + user;
                if (!addedNodes.has(userId)) {
                    nodes.push({ id: userId, label: 'User: ' + user, group: 'user', size: 24 });
                    edges.push({ from: userId, to: 'host_local', label: 'Logged on' });
                    addedNodes.add(userId);
                }
            });

            // Iterate Profiles
            Object.values(programProfiles).forEach(p => {
                const procId = 'proc_' + p.name.lower;
                nodes.push({ 
                    id: p.name, 
                    label: p.name, 
                    group: 'process', 
                    title: `Type: Executable\\nConfidence Score: ${p.evidence_score}/6\\nRuns: ${p.prefetch_run_count + p.userassist_run_count}`
                });
                addedNodes.add(p.name);

                // Add Resolved Paths
                p.paths.forEach(pth => {
                    if (pth && pth.includes('\\\\')) {
                        const pathId = 'path_' + pth;
                        if (!addedNodes.has(pathId)) {
                            nodes.push({ id: pathId, label: pth.split('\\\\').pop(), group: 'path', title: pth });
                            addedNodes.add(pathId);
                        }
                        edges.push({ from: p.name, to: pathId, label: 'Located' });
                    }
                });

                // Add Artifact Source nodes & links
                p.sources_present.forEach(src => {
                    const srcId = 'src_' + src;
                    if (!addedNodes.has(srcId)) {
                        nodes.push({ id: srcId, label: src, group: 'source' });
                        addedNodes.add(srcId);
                    }
                    edges.push({ from: p.name, to: srcId, label: 'Evidenced' });
                });
            });

            // Map timeline process spawning events to users
            timelineEvents.forEach(ev => {
                if (ev.action === "Process Spawn (Event 4688)") {
                    const details = ev.details;
                    // Extract running user
                    const userMatch = details.match(/Running User:\\s*([^\\s,]+)/);
                    if (userMatch && userMatch[1]) {
                        const user = userMatch[1];
                        const userId = 'user_' + user;
                        if (addedNodes.has(userId) && addedNodes.has(ev.name)) {
                            edges.push({ from: userId, to: ev.name, label: 'Executed' });
                        }
                    }
                }
            });

            const container = document.getElementById('network-vis');
            const data = {
                nodes: new vis.DataSet(nodes),
                edges: new vis.DataSet(edges)
            };

            const options = {
                groups: {
                    host: { shape: 'star', color: { background: '#ef4444', border: '#b91c1c' }, font: { color: '#ffffff' } },
                    user: { shape: 'triangle', color: { background: '#f59e0b', border: '#b45309' }, font: { color: '#ffffff' } },
                    process: { shape: 'dot', color: { background: '#6366f1', border: '#4338ca' }, font: { color: '#ffffff' } },
                    path: { shape: 'diamond', color: { background: '#10b981', border: '#047857' }, font: { color: '#ffffff' } },
                    source: { shape: 'square', color: { background: '#a855f7', border: '#7e22ce' }, font: { color: '#ffffff' } }
                },
                physics: {
                    stabilization: true,
                    barnesHut: {
                        gravitationalConstant: -2000,
                        centralGravity: 0.3,
                        springLength: 95
                    }
                },
                interaction: { hover: true, tooltipDelay: 200 }
            };

            networkInstance = new vis.Network(container, data, options);
        }

        // Render File System Tree
        function renderFileTree() {
            const container = document.getElementById('tree-container');
            const paths = [];

            // Collect all unique paths
            Object.values(programProfiles).forEach(p => {
                p.paths.forEach(pth => { if (pth && pth.includes('\\\\')) paths.push(pth); });
            });
            timelineEvents.forEach(ev => {
                if (ev.path && ev.path.includes('\\\\')) paths.push(ev.path);
            });

            const uniquePaths = [...new Set(paths)].sort();

            // Build hierarchical tree object
            const tree = {};
            uniquePaths.forEach(p => {
                const parts = p.split('\\\\');
                let current = tree;
                parts.forEach((part, i) => {
                    if (!part) return;
                    if (!current[part]) {
                        current[part] = { _files: [], _name: part };
                    }
                    if (i === parts.length - 1) {
                        // Leaf node (File)
                        current[part]._isFile = true;
                    }
                    current = current[part];
                });
            });

            // Recursive element builder
            function buildHtml(node) {
                const ul = document.createElement('ul');
                ul.style.listStyle = 'none';
                ul.style.paddingLeft = '1.25rem';
                
                Object.keys(node).forEach(key => {
                    if (key === '_files' || key === '_name' || key === '_isFile') return;
                    
                    const child = node[key];
                    const li = document.createElement('li');
                    li.className = 'tree-node';
                    
                    if (child._isFile) {
                        li.className += ' tree-file';
                        li.innerHTML = `📄 ${key}`;
                    } else {
                        li.className += ' tree-folder';
                        const toggle = document.createElement('span');
                        toggle.className = 'tree-toggle';
                        toggle.innerText = '▼ ';
                        li.appendChild(toggle);
                        li.appendChild(document.createTextNode(`📁 ${key}`));
                        
                        const childUl = buildHtml(child);
                        li.appendChild(childUl);
                        
                        // Toggle logic
                        toggle.onclick = (e) => {
                            e.stopPropagation();
                            if (childUl.style.display === 'none') {
                                childUl.style.display = '';
                                toggle.innerText = '▼ ';
                            } else {
                                childUl.style.display = 'none';
                                toggle.innerText = '▶ ';
                            }
                        };
                    }
                    ul.appendChild(li);
                });
                return ul;
            }

            container.appendChild(buildHtml(tree));
        }

        // Build Charts
        window.addEventListener('DOMContentLoaded', (event) => {
            renderFileTree();

            // Chart 1: Source distribution
            const sourceCounts = {};
            timelineEvents.forEach(e => {
                const src = e.source.split(' ')[0]; // E.g. "Event" or "Prefetch"
                sourceCounts[src] = (sourceCounts[src] || 0) + 1;
            });

            new Chart(document.getElementById('sourceChart'), {
                type: 'doughnut',
                data: {
                    labels: Object.keys(sourceCounts),
                    datasets: [{
                        data: Object.values(sourceCounts),
                        backgroundColor: [
                            'rgba(168, 85, 247, 0.6)', // purple (Prefetch)
                            'rgba(236, 72, 153, 0.6)', // pink (LNK)
                            'rgba(244, 63, 94, 0.6)',  // red (JumpList)
                            'rgba(59, 130, 246, 0.6)',  // blue (Shimcache/Event)
                            'rgba(16, 185, 129, 0.6)',  // green (Amcache)
                            'rgba(245, 158, 11, 0.6)'   // amber (Registry)
                        ],
                        borderColor: 'rgba(255,255,255,0.1)',
                        borderWidth: 1
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'right', labels: { color: '#f3f4f6' } }
                    }
                }
            });

            // Chart 2: Top executed programs
            const sortedProfiles = Object.values(programProfiles)
                .sort((a, b) => (b.prefetch_run_count + b.userassist_run_count) - (a.prefetch_run_count + a.userassist_run_count))
                .slice(0, 10);

            new Chart(document.getElementById('execsChart'), {
                type: 'bar',
                data: {
                    labels: sortedProfiles.map(p => p.name),
                    datasets: [{
                        label: 'Total Execution Count',
                        data: sortedProfiles.map(p => p.prefetch_run_count + p.userassist_run_count),
                        backgroundColor: 'rgba(99, 102, 241, 0.6)',
                        borderColor: 'rgba(99, 102, 241, 1)',
                        borderWidth: 1
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { ticks: { color: '#9ca3af' } },
                        y: { ticks: { color: '#9ca3af' } }
                    }
                }
            });

            // Chart 3: Timeline density
            const dayCounts = {};
            timelineEvents.forEach(e => {
                if (e.timestamp) {
                    const day = e.timestamp.substring(0, 10);
                    dayCounts[day] = (dayCounts[day] || 0) + 1;
                }
            });
            const sortedDays = Object.keys(dayCounts).sort();

            new Chart(document.getElementById('timelineChart'), {
                type: 'line',
                data: {
                    labels: sortedDays,
                    datasets: [{
                        label: 'Forensic Actions Recorded',
                        data: sortedDays.map(d => dayCounts[d]),
                        backgroundColor: 'rgba(16, 185, 129, 0.1)',
                        borderColor: 'rgba(16, 185, 129, 0.8)',
                        borderWidth: 2,
                        fill: true,
                        tension: 0.3
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        x: { ticks: { color: '#9ca3af' } },
                        y: { ticks: { color: '#9ca3af', beginAtZero: true } }
                    }
                }
            });
        });
    </script>
</body>
</html>
"""

class ReportGenerator:
    """Generates the interactive, glassmorphic HTML correlation timeline report."""
    def __init__(self, timeline, profiles, anomalies):
        self.timeline = timeline
        self.profiles = profiles
        self.anomalies = anomalies

    def generate(self, output_path):
        # Format timestamps for display in HTML template
        formatted_timeline = []
        for ev in self.timeline:
            ts = ev.get('timestamp')
            formatted_ts = ts.strftime('%Y-%m-%d %H:%M:%S') if isinstance(ts, datetime) else str(ts)
            
            formatted_timeline.append({
                'timestamp': formatted_ts,
                'source': ev.get('source'),
                'name': ev.get('name'),
                'action': ev.get('action'),
                'path': ev.get('path', ''),
                'details': ev.get('details', ''),
                'event_id': ev.get('event_id', 0),
                'properties': ev.get('properties', {})
            })

        # Format profile timestamps to ISO format for JSON compatibility
        formatted_profiles = {}
        for key, p in self.profiles.items():
            formatted_profiles[key] = {
                'name': p['name'],
                'best_path': p['best_path'],
                'paths': p['paths'],
                'prefetch_run_count': p['prefetch_run_count'],
                'prefetch_hash': p['prefetch_hash'],
                'prefetch_last_run': p['prefetch_last_run'].isoformat() if isinstance(p['prefetch_last_run'], datetime) else p['prefetch_last_run'],
                'prefetch_loaded_files': p['prefetch_loaded_files'],
                'lnk_creation_time': p['lnk_creation_time'].isoformat() if isinstance(p['lnk_creation_time'], datetime) else p['lnk_creation_time'],
                'lnk_modification_time': p['lnk_modification_time'].isoformat() if isinstance(p['lnk_modification_time'], datetime) else p['lnk_modification_time'],
                'shimcache_last_modified': p['shimcache_last_modified'].isoformat() if isinstance(p['shimcache_last_modified'], datetime) else p['shimcache_last_modified'],
                'amcache_last_written': p['amcache_last_written'].isoformat() if isinstance(p['amcache_last_written'], datetime) else p['amcache_last_written'],
                'amcache_publisher': p['amcache_publisher'],
                'amcache_sha1': p['amcache_sha1'],
                'userassist_run_count': p['userassist_run_count'],
                'userassist_last_run': p['userassist_last_run'].isoformat() if isinstance(p['userassist_last_run'], datetime) else p['userassist_last_run'],
                'file_size': p['file_size'],
                'sources_present': list(p['sources_present']),
                'evidence_score': p['evidence_score']
            }

        # Calculate time windows
        if formatted_timeline:
            timeline_start = formatted_timeline[0]['timestamp']
            timeline_end = formatted_timeline[-1]['timestamp']
        else:
            timeline_start = "N/A"
            timeline_end = "N/A"

        # Unique sources present in timeline
        sources = set(ev['source'] for ev in formatted_timeline)

        # Build list of active logons
        active_logons = []
        for ev in formatted_timeline:
            if ev.get('event_id') == 4624:
                user = ev.get('properties', {}).get('TargetUserName')
                if user and user not in active_logons:
                    active_logons.append(user)

        # Render HTML using Jinja2
        template = Template(HTML_TEMPLATE)
        rendered_html = template.render(
            generation_time=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
            timeline_start=timeline_start,
            timeline_end=timeline_end,
            total_events=len(formatted_timeline),
            total_profiles=len(formatted_profiles),
            total_anomalies=len(self.anomalies),
            total_sources=len(sources),
            timeline=formatted_timeline,
            profiles=formatted_profiles,
            anomalies=self.anomalies,
            active_logons=active_logons
        )

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(rendered_html)
        return output_path
