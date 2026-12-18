# Public CI container identity baseline and metadata pilot

The actual container declarations in the central framework are mutable
MariaDB and PostgreSQL tags. Reviewing the successful PR 20 CI job logs
also identified a Selenium image downloaded by the Moodle browser tests.
The exact Docker pull summary digests below are historical observations,
not proofs of the running service's platform, layers, contents or security.
Only the fixed public image identities are retained; raw CI logs are not
published or sent to registry/advisory services.

| Successful CI job | Observed image tag | Reported pull digest |
|---|---|---|
| [installed / moodle-browser](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50348094089/job/155317890349) | mariadb:10.11 | `sha256:c337adf7a93246ddfda55015e45c8c7a0c7cb04674e4fcde7f8c471dd4f1cf71` |
| [technical / moodle / PHP 8.3 / mariadb](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50348094089/job/155317891208) | mariadb:10.11 | `sha256:c337adf7a93246ddfda55015e45c8c7a0c7cb04674e4fcde7f8c471dd4f1cf71` |
| [technical / moodle / PHP 8.3 / mariadb](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50348094089/job/155317891208) | selenium/standalone-chrome:4 | `sha256:581f15bc9b0c9a57bab3fdc1c46341e3b769e0d3a342639242bdee5855d9c905` |
| [technical / moodle / PHP 8.4 / mariadb](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50348094089/job/155317891218) | mariadb:10.11 | `sha256:c337adf7a93246ddfda55015e45c8c7a0c7cb04674e4fcde7f8c471dd4f1cf71` |
| [technical / moodle / PHP 8.4 / mariadb](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50348094089/job/155317891218) | selenium/standalone-chrome:4 | `sha256:581f15bc9b0c9a57bab3fdc1c46341e3b769e0d3a342639242bdee5855d9c905` |
| [technical / moodle / PHP 8.3 / pgsql](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50348094089/job/155317891220) | postgres:16 | `sha256:a58e0deb74f7f4e9241cabc21dc18b9ba9d1e6d311fe099edbfd52fc8692c811` |
| [technical / moodle / PHP 8.3 / pgsql](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50348094089/job/155317891220) | selenium/standalone-chrome:4 | `sha256:581f15bc9b0c9a57bab3fdc1c46341e3b769e0d3a342639242bdee5855d9c905` |
| [technical / moodle / PHP 8.4 / pgsql](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50348094089/job/155317891263) | postgres:16 | `sha256:a58e0deb74f7f4e9241cabc21dc18b9ba9d1e6d311fe099edbfd52fc8692c811` |
| [technical / moodle / PHP 8.4 / pgsql](https://github.com/jontulloch/moodle-plugin-quality-framework/actions/runs/50348094089/job/155317891263) | selenium/standalone-chrome:4 | `sha256:581f15bc9b0c9a57bab3fdc1c46341e3b769e0d3a342639242bdee5855d9c905` |

The pilot verifies these three exact public digest identities (never a
newly resolved mutable tag) against metadata from the official Docker Hub
registry. See [Docker registry API](https://docs.docker.com/reference/api/registry/latest/)
and [public anonymous token exchange](https://docs.docker.com/reference/api/registry/auth/).
One token then at most two manifest GETs per repository; at most nine fixed
or validated digest-scoped requests total (256 KiB each including headers).
No user/account credentials; only ephemeral anonymous public pull tokens,
held in memory and supplied via stdin, never saved in evidence or printed.
No redirects, user-configured proxy, arbitrary repository/URL, image
layers, image execution or Docker daemon access.

The SHA-256 of raw manifest bytes must match the observed digest and digest
header. For an index, a single unambiguous linux/amd64 descriptor and
child manifest with matching digest, media type and size are required.
The output contains configuration digest, layer count and declared layer
bytes only; it does not retrieve configuration or layer blobs. A valid
single-manifest digest alone cannot prove the selected platform; it remains
Not assessed for platform. Missing/unavailable results fail closed and do
not establish absence of vulnerabilities. Even verified registry metadata
cannot establish the architecture or packages that actually ran in the
historical job. Source CI logs are not cryptographic attestation.

The optional central main-only workflow requires a fresh confirmed first
dispatch. Report generation is not a security pass or release gate. Existing
CI requirements remain unchanged. Local tests are entirely offline and
cover exact-byte digests, platform ambiguity, response parsing, anonymous
token handling, bounded transfers and unapproved scope. No plugin is changed.

## Next increment: vulnerability scanner evaluation

Identity is a prerequisite, not the vulnerability assessment. All rows remain
**Vulnerability status: Not assessed**. After successful live metadata
validation, compare candidate free/open-source scanners for image/SBOM coverage,
database/download budgets, runtime isolation and offline advisory matching.
Use a fixed public digest only in a separate opt-in pilot and avoid scanning
or transferring private dependencies. Do not silently change the mutable
service tags or existing CI gates. Selenium can be large; start with one
bounded database image and measure before expanding.
