# Dock protocol

The Dock protocol now lives in its own repository, part of OwnWaters:
**[joshlove007/OwnWaters-Dock](https://github.com/joshlove007/OwnWaters-Dock)**.

SHIP implements **Dock protocol 1, revision 1.4.0** (wire version 1) as an app. See
[integration-contract.md](../integration-contract.md#docking-contract-version-2) for what SHIP offers and what it
doesn't do yet. The revision SHIP was built against is
[c0ce621](https://github.com/joshlove007/OwnWaters-Dock/tree/c0ce6210643a5139eb42fae38cd57187f81fb4e0):
[protocol.md](https://github.com/joshlove007/OwnWaters-Dock/blob/c0ce6210643a5139eb42fae38cd57187f81fb4e0/protocol.md),
[dock-app.schema.json](https://github.com/joshlove007/OwnWaters-Dock/blob/c0ce6210643a5139eb42fae38cd57187f81fb4e0/dock-app.schema.json) and
[example-dock-app.json](https://github.com/joshlove007/OwnWaters-Dock/blob/c0ce6210643a5139eb42fae38cd57187f81fb4e0/example-dock-app.json).

SHIP's tests check its manifest against a pinned copy of the schema and the example in
[tests/Ship.Tests/TestData/OwnWatersDock](../../tests/Ship.Tests/TestData/OwnWatersDock/README.md).
