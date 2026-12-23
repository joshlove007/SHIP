# Dock protocol

The Dock protocol now lives in its own repository, part of OwnWaters:
**[joshlove007/OwnWaters-Dock](https://github.com/joshlove007/OwnWaters-Dock)**.

SHIP implements **Dock protocol 1, revision 1.2.1** (wire version 1) as an app. See
[integration-contract.md](../integration-contract.md#docking-contract-version-2) for what SHIP offers and what it
doesn't do yet. The revision SHIP was built against is
[17c9c8d](https://github.com/joshlove007/OwnWaters-Dock/tree/17c9c8d2f5e6811c8140cbaaca446775ec40a76c):
[protocol.md](https://github.com/joshlove007/OwnWaters-Dock/blob/17c9c8d2f5e6811c8140cbaaca446775ec40a76c/protocol.md),
[dock-app.schema.json](https://github.com/joshlove007/OwnWaters-Dock/blob/17c9c8d2f5e6811c8140cbaaca446775ec40a76c/dock-app.schema.json) and
[example-dock-app.json](https://github.com/joshlove007/OwnWaters-Dock/blob/17c9c8d2f5e6811c8140cbaaca446775ec40a76c/example-dock-app.json).

SHIP's tests check its manifest against a pinned copy of the schema and the example in
[tests/Ship.Tests/TestData/OwnWatersDock](../../tests/Ship.Tests/TestData/OwnWatersDock/README.md).
