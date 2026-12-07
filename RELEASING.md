# Releasing cert-broker-caddy

## Version policy

Before `1.0.0`, release compatible fixes and packaging/documentation changes as patch versions and behavioral/interface additions as minor versions. Breaking Go module or Caddy configuration changes require an explicit major-version transition.

## Release requirements

- Changes are merged to `main`.
- CI passes formatting, tests, vet, and module verification.
- `CHANGELOG.md` includes the release version.
- `go.mod` remains at the public `github.com/smudge1977/cert-broker-caddy` module path.
- Public README examples use generic domains and an immutable version tag.
- A clean local `go test ./...` and `go vet ./...` pass.

## Release steps

1. Update `CHANGELOG.md`.
2. Merge the release change to `main`.
3. Create an annotated semantic-version tag and push it:

   ```sh
   git tag -a v0.1.1 -m 'cert-broker-caddy 0.1.1'
   git push origin v0.1.1
   ```

4. Create a GitHub Release from the tag with compatibility and security notes.
5. Verify Go module and `xcaddy` resolution using the release tag.

The primary artifact is the tagged Go module. Do not publish a standalone Caddy binary unless a separate distribution requirement is defined.
