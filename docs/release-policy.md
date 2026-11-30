# Release compatibility

Owner CI checks the source version and qualifies the runtime image. The owner
publisher verifies the requested tag, the source version, and the successful
qualification and version-policy runs before publication. The tag-push version
workflow checks the owner contract against its latest immutable stable release.
The first release validates its own declared package contract. Spanopticon admits the published image
through its own [release workflow](https://github.com/hyperme-sh/spanopticon/blob/main/docs/releases.md).

See [Releasing](releasing.md) for the current channels.
