# OwnWaters-Dock test data

Test data, not a second copy of the spec: `dock-app.schema.json` and `example-dock-app.json` are byte-identical
copies from [joshlove007/OwnWaters-Dock](https://github.com/joshlove007/OwnWaters-Dock) at commit
`4a6ff7ed7ddf11b98d4e7e6452ff2b62b4ed037c` (Dock protocol revision 1.6.0).

`DockSchema` validates SHIP's live manifest against the schema, and `DockPortalTests` compares it with the example.
Tests never fetch these over the network. Bump them deliberately, to a new commit of OwnWaters-Dock, when SHIP adopts
a new revision, and update the SHA here and the revision in `docs/integration-contract.md` in the same PR.
