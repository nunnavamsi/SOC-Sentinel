# SOC Sentinel — Command Center v2

A lightweight, browser-based SOC analyst practice console with 45 hands-on training cases. The interface uses a dark security operations theme with fictional alert queues, event timelines and case evidence. All datasets and identities are synthetic. It does not access real systems, run attacks or connect to a security platform.

## Features

- 45 practical cases and 310 synthetic records; search, timeline, evidence, configuration decisions and incident ticket practice.
- Restricted local SPL, AQL and Wireshark display-filter simulations. No real vendor software or packet capture.
- 90 scored daily questions, 90 interview prompts and three timed assessments.
- Local progress, optional backup/import and report export. No telemetry, cloud database or login.
- Static web app with Home Screen installation metadata and service-worker offline caching; actual support varies by browser and device.

## Run

Open public/index.html in a browser for local testing. To use offline caching, serve the public directory over HTTPS (or a supported localhost development context). Home Screen installation is not a native App Store application.

## Rebuild and test

Python 3 and Node.js are development tools only. No runtime dependencies.

    cd src
    python build.py
    node test_engine.js
    node test_ui.js
    cd ..
    python build_public.py
    node test_sw.js

The source folder contains the original curriculum generators and runtime scripts. The public folder contains all six static deployment assets. The tests drive the actual JavaScript through a simulated DOM and test the service worker with mocked browser APIs. Device-specific layout, storage and offline behavior still require real-device acceptance.

## Hosting

Deploy only the public directory to the static HTTPS hosting service of your choice. The included firebase.json is a generic Firebase Hosting configuration; it contains no project identity or credentials. Select and verify your own project explicitly. The site is not a real monitoring console or a security certification.

## Privacy and contribution

Exercise identities, records, dates, addresses and hostnames are training examples. Documentation-reserved IP ranges and example domains are used. Personal progress, exported tickets and backup JSON stay on the user's browser/device; they must not be committed. Never enter actual credentials, employer records, tokens, or live security logs in the console.

Before publishing, stage only the listed source and static assets; check the staged diff and commit identity. Never add Firebase cache, local project settings, secrets, downloaded backups or machine-specific configuration.
