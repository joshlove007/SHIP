# Dock protocol

The Dock protocol now lives in its own repository, part of OwnWaters:
**[joshlove007/OwnWaters-Dock](https://github.com/joshlove007/OwnWaters-Dock)**.

SHIP implements **Dock protocol 1, revision 1.2.0** (wire version 1) as an app. See
[integration-contract.md](../integration-contract.md#docking-contract-version-2) for what SHIP offers and what it
doesn't do yet. The revision SHIP was built against is
[c3ec100](https://github.com/joshlove007/OwnWaters-Dock/tree/c3ec1009da2080882eca171598ea7b14c7799bc6):
[protocol.md](https://github.com/joshlove007/OwnWaters-Dock/blob/c3ec1009da2080882eca171598ea7b14c7799bc6/protocol.md),
[dock-app.schema.json](https://github.com/joshlove007/OwnWaters-Dock/blob/c3ec1009da2080882eca171598ea7b14c7799bc6/dock-app.schema.json) and
[example-dock-app.json](https://github.com/joshlove007/OwnWaters-Dock/blob/c3ec1009da2080882eca171598ea7b14c7799bc6/example-dock-app.json).

SHIP's tests check its manifest against a pinned copy of the schema and the example in
[tests/Ship.Tests/TestData/OwnWatersDock](../../tests/Ship.Tests/TestData/OwnWatersDock/README.md).
