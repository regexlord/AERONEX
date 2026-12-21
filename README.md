# AERONEX | Aviation Technical Information \& Maintenance Management

**Version 0.1.2 - Windows desktop application**

**Original project developer and maintainer:** Yağmur Kahraman

AERONEX is an independent aviation-oriented software project that brings hierarchical technical records, permission-aware search, documents, S1000D modules, aircraft configuration, maintenance planning, work orders, personnel, inventory and approval workflows into one desktop interface.

## Features

* Hierarchical record navigation and global permission-aware search
* Role-based authorization (admin, viewer, limited), department permissions and audit history
* Document and image upload, preview and download
* S1000D XML validation, revision history, applicability and configuration
* Personnel, leave, material, component, warehouse and stock management
* Maintenance plans, work orders, document linking and selected-folder filename matching
* Request/approval infrastructure and eight locale options
* Windows desktop wrapper with Qt WebEngine and a local FastAPI/SQLite backend



\## Application Screenshots

### Login Screen

![Login](docs/screenshots/login.png)

### Main Dashboard

![Dashboard](docs/screenshots/dashboard.png)

### Record Management

![Record management](docs/screenshots/add-record.png)

### User Management

![User management](docs/screenshots/users.png)

## Technology

Python 3.13.17, FastAPI, SQLite V5, PySide6/Qt WebEngine, HTML, CSS and JavaScript. The separately prepared local Windows installer was built using PyInstaller and Inno Setup.

## Validation summary (2026-12-21)

| Evidence | Result |
|---|---|
| Latest full regression run | 18,595 passed, 1 skipped, 1 failed |
| Follow-up API inventory test | Passed; expected route count corrected from 74 to 76 |
| Additional subtests in full run | 9 passed |
| API operations | 76 |
| Stage 17 benchmark (historical) | 12/12 profiles accepted |
| Frozen EXE package (historical) | 3,239 files verified |
| Local installer rehearsal (historical) | Passed |

The single full-suite failure was an outdated API inventory expectation after two background-management routes were added. The inventory expectation was corrected and the targeted API inventory test subsequently passed. The entire suite has not been rerun after that correction.

### Remaining release considerations

Automated installed-download byte parity, independent UNC testing, code signing, and third-party asset redistribution review remain open. The project does not claim aviation certification or regulatory approval.


## Source snapshot and local dependencies

This open-source snapshot includes a verified project source subset. Third-party S1000D schemas, the official bike sample XML and aviation visual assets are withheld from publication pending redistribution review. They must be restored from an authorized source to reproduce the complete local build. This snapshot alone is not a full installer or complete standalone runtime. Some tests and application features require the withheld files and authorized dependencies.

No personal database, backup, environment, password, test output or installer binary is included. Use the approved local development environment and the project requirements; never commit credentials or real operational data.

## Release status

Local Windows installation and login were confirmed by the project owner. Public distribution of the Windows installer remains locked until the remaining checks and rights review are completed.

## License

Original project code and documentation are offered under the [MIT License](LICENSE), subject to the scope described in [NOTICE](NOTICE). Contributions and forks are welcome. Third-party components retain their respective terms.

## Documentation

See [Türkçe proje özeti](docs/PROJE_OZETI_TR.md) and [Third-party review](docs/THIRD_PARTY_REVIEW.md).

## Download

[Download AERONEX 0.1.2 for Windows](https://github.com/regexlord/AERONEX/releases/download/v0.1.2/AERONEX_0.1.2_Windows_Download.zip)

Download the ZIP file, extract it, and run the installer inside.
