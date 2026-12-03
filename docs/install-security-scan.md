# Installing the container security scan in a service's CI/CD

How the shared [`grype-policy-scan`](https://github.com/EmVee-hub/github-actions#action-actionsgrype-policy-scan)
action is installed in this repo, and how a service built from this
blueprint hands its image to the GitOps repos that deploy it.

This repo is the **pre-deploy gate**: it scans the image before it's
published. The images that are actually running are checked separately, on
a schedule, by the GitOps repos:

| Repo | Deploys to | Checks running images with | Guide |
|---|---|---|---|
| `service-blueprint` (this repo) | builds and publishes the image | Grype, before publishing | this page |
| `argocd-tf-defender` | AKS, via Argo CD | Grype + VEX, daily (`running-image-scan`) | `docs/install-running-image-scan.md` in that repo |
| `argocd-tf-aws` | EKS, via Argo CD | Grype + VEX, daily (`running-image-scan`) | `docs/install-running-image-scan.md` in that repo |

```mermaid
flowchart LR
  subgraph SB["service-blueprint CI/CD"]
    B["docker build"] --> G["grype-policy-scan<br/>BOD 26-04 + EPSS + VEX"]
    G -->|ALLOW| P["push to ACR / ECR<br/>record the digest"]
  end
  P -->|"PR: new image digest"| GA["argocd-tf-defender"]
  P -->|"PR: new image digest"| GW["argocd-tf-aws"]
  GA -->|Argo CD sync| AKS[(AKS)]
  GW -->|Argo CD sync| EKS[(EKS)]
  AKS -.->|"daily: running-image-scan<br/>(Grype + VEX)"| GA
  EKS -.->|"daily: running-image-scan<br/>(Grype + VEX)"| GW
```

Both checks use the same scanner (Grype), the same OpenVEX format and the
same policy (CISA BOD 26-04 + EPSS), and give
the same ALLOW / BLOCK / REVIEW_REQUIRED result. The pre-deploy gate stops a
bad image from being published. The running scan catches CVEs published
after the image was deployed, and images that never went through this gate.

## 1. What's already installed

`.github/workflows/ci.yml`, job `build-scan`:

| Step | What it does |
|---|---|
| `actions/checkout` | Gets the code, the `Dockerfile` and `vex/openvex.json`. |
| `docker build` | Builds `service-blueprint:ci-<sha>` locally. Nothing is pushed. |
| `anchore/scan-action/download-grype` | Installs Grype. Its version must match the action's `grype-version` (PR #16 pins both to 0.122.1). |
| `EmVee-hub/github-actions/actions/grype-policy-scan@<sha>` | Scans the local image, applies VEX, downloads CISA KEV / FIRST EPSS / CISA-ADP SSVC, and decides ALLOW / BLOCK / REVIEW_REQUIRED. |
| `actions/upload-artifact` | Keeps `security-reports/` (`report.md`, `decision.json`) as a workflow artifact, even when the scan fails. |

Every action is pinned to a full commit SHA. Update a pin on purpose,
after the action's own tests pass, never automatically.

The runner needs outbound HTTPS to `cisa.gov`, `api.first.org` and
`cveawg.mitre.org`. If a lookup fails, the result is REVIEW_REQUIRED,
not a misleading ALLOW.

## 2. Settings to review per service

```yaml
      - name: Scan, apply VEX, evaluate security policy
        id: security
        uses: EmVee-hub/github-actions/actions/grype-policy-scan@<reviewed-sha>
        with:
          image: service-blueprint:ci-${{ github.sha }}
          vex-path: vex/openvex.json
          exposure: unknown   # public | internal | unknown
          mode: shadow        # enforce once results are trusted
          grype-binary: ${{ steps.install-grype.outputs.cmd }}
```

| Input | Set it to |
|---|---|
| `image` | The image the step before it built. Scan the **same** image you will push (see step 3). |
| `exposure` | `public` if the service is reachable from the internet, `internal` if only from private networks. `unknown` is scored as public. |
| `vex-path` | This repo's OpenVEX file. It starts with `statements: []`, so **nothing is suppressed** until someone reviews and adds a statement. |
| `mode` | `shadow` reports only. `enforce` fails the job (exit 3) unless the result is ALLOW. |

## 3. Add publishing after the gate

The blueprint stops at the scan. A real service adds the publish steps **in
the same job, after the scan step**. That way the pushed image is the
scanned image: rebuilding in another job could give different content.

```yaml
      # After "Scan, apply VEX, evaluate security policy".
      # In enforce mode a non-ALLOW result has already failed the job, so
      # nothing below runs. In shadow mode it runs anyway: turn on enforce
      # before you rely on this gate.
      - name: Push image and record its digest
        if: github.event_name == 'push' && github.ref == 'refs/heads/main'
        id: publish
        env:
          LOCAL_IMAGE: service-blueprint:ci-${{ github.sha }}
          REMOTE_IMAGE: ${{ vars.REGISTRY }}/service-blueprint:${{ github.sha }}
        run: |
          docker tag "$LOCAL_IMAGE" "$REMOTE_IMAGE"
          docker push "$REMOTE_IMAGE"
          pinned_image=$(docker inspect --format '{{index .RepoDigests 0}}' "$REMOTE_IMAGE")
          echo "image=$pinned_image" >> "$GITHUB_OUTPUT"
          echo "Published \`$pinned_image\`" >> "$GITHUB_STEP_SUMMARY"
```

Log in to the registry first:
- **ACR:** `azure/login` (OIDC), then `az acr login --name <registry>`;
- **ECR:** `aws-actions/configure-aws-credentials` (OIDC), then `aws-actions/amazon-ecr-login`.

Use OIDC, not stored passwords or access keys.

## 4. Promote the digest to the GitOps repo

Deploy the **digest** from step 3 (`registry/service-blueprint@sha256:…`),
not a tag. A tag can be moved to other content; a digest can't. So a digest
guarantees that the image that runs is the image Grype scanned. It also lets
the running scan and VEX match the image exactly, because both work by digest.

Open a pull request in the GitOps repo that changes the image reference:

| Deploys to | GitOps repo | Registry |
|---|---|---|
| AKS | `argocd-tf-defender` | ACR |
| EKS | `argocd-tf-aws` | ECR |

How the PR is opened is your choice: a release workflow using a GitHub App
token limited to that repo, Argo CD Image Updater in digest mode, or by
hand. Argo CD deploys it after the PR is merged.

## 5. Move from shadow to enforce

1. Run in `shadow` for a few weeks. Read `report.md` in the job summary for
   every main build.
2. For each BLOCK, fix it (update the base image or package) or, if the
   code isn't affected, add a reviewed OpenVEX statement for that image's
   digest and CVE.
3. Investigate each REVIEW_REQUIRED. Common causes: a finding with no CVE
   (GHSA only), or a failed intelligence lookup.
4. Switch to `mode: enforce`. From then on, the publish steps only run for
   ALLOW images.

## What this repo doesn't do

- **Scan running images.** That's the scheduled scan in the GitOps repos (see
  the table at the top). A CVE published after deployment shows up there,
  not here.
- **Verify images at deploy time.** Argo CD and the cluster don't check that
  an image passed this gate. Deploying by digest, through reviewed GitOps PRs,
  is what connects the two.
