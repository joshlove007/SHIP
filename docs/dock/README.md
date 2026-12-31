# Dock protocol

The Dock protocol now lives in its own repository, part of OwnWaters:
**[joshlove007/OwnWaters-Dock](https://github.com/joshlove007/OwnWaters-Dock)**.

SHIP implements **Dock protocol 1, revision 1.3.0** (wire version 1) as an app. See
[integration-contract.md](../integration-contract.md#docking-contract-version-2) for what SHIP offers and what it
doesn't do yet. The revision SHIP was built against is
[78e1659](https://github.com/joshlove007/OwnWaters-Dock/tree/78e1659307a58999a8baf5dc4ffd4b86272180bf):
[protocol.md](https://github.com/joshlove007/OwnWaters-Dock/blob/78e1659307a58999a8baf5dc4ffd4b86272180bf/protocol.md),
[dock-app.schema.json](https://github.com/joshlove007/OwnWaters-Dock/blob/78e1659307a58999a8baf5dc4ffd4b86272180bf/dock-app.schema.json) and
[example-dock-app.json](https://github.com/joshlove007/OwnWaters-Dock/blob/78e1659307a58999a8baf5dc4ffd4b86272180bf/example-dock-app.json).

SHIP's tests check its manifest against a pinned copy of the schema and the example in
[tests/Ship.Tests/TestData/OwnWatersDock](../../tests/Ship.Tests/TestData/OwnWatersDock/README.md).
