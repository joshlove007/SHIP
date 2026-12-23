# OwnWaters-Dock test data

Test data, not a second copy of the spec: `dock-app.schema.json` and `example-dock-app.json` are byte-identical
copies from [joshlove007/OwnWaters-Dock](https://github.com/joshlove007/OwnWaters-Dock) at commit
`17c9c8d2f5e6811c8140cbaaca446775ec40a76c` (Dock protocol revision 1.2.1).

`DockSchema` validates SHIP's live manifest against the schema, and `DockPortalTests` compares it with the example.
Tests never fetch these over the network. Bump them deliberately, to a new commit of OwnWaters-Dock, when SHIP adopts
a new revision, and update the SHA here and the revision in `docs/integration-contract.md` in the same PR.
