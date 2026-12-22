# Plan: Create Eve Auth Manager documentation with Zensical

**Status:** Implemented locally; awaiting user review. Publishing and the
future skill remain separate work.

## Goal and scope

Create a clear, task-oriented documentation site for people using the `eve-auth`
CLI and Python API. Use the existing Zensical setup, not a new project. The
site should help a new user complete a safe first authorization and help
returning users find accurate guides and reference information.

This plan proposes a first documentation release. Page names and grouping
below are a working design, not evidence that the pages already exist.
Application behavior, new features, publishing changes, and dependency
additions are outside scope unless separately approved.

After the Eve Auth documentation process has been refined, use the experience
to inform a reusable skill for producing consistent Zensical documentation
across the pfmsoft family of apps. Capture notes during this work; creating
the skill itself is a later task.

## Starting point

- [`pyproject.toml`](../../pyproject.toml) already includes Zensical in the
  development dependency group. Python and dependency requirements there are
  authoritative.
- [`zensical.toml`](../../zensical.toml) already configures site metadata,
  theme features, Markdown extensions, and explicit navigation.
- [`docs/index.md`](../../docs/index.md) and
  [`docs/markdown.md`](../../docs/markdown.md) are Zensical starter content,
  not project documentation.
- [`README.md`](../../README.md) contains existing installation, security,
  CLI, and API guidance. Treat it as useful starting material, but verify
  details against current source and maintained tests before reusing them.
- [`.github/workflows/docs.yaml`](../../.github/workflows/docs.yaml) currently
  runs a placeholder; its deployment job is commented out. Do not assume the
  site is published. [`dev/docs/zensical-setup.md`](../docs/zensical-setup.md)
  is setup guidance, not proof that its proposed plugin or deployment is
  enabled.

## Review Zensical and establish the writing approach

Before writing, review the current official documentation, starting with
[Get started](https://zensical.org/docs/get-started/). Also review the relevant
pages for [navigation](https://zensical.org/docs/setup/navigation/),
[code blocks](https://zensical.org/docs/authoring/code-blocks/),
[previewing](https://zensical.org/docs/usage/preview/),
[building](https://zensical.org/docs/usage/build/), and
[validation](https://zensical.org/docs/setup/validation/). Consult additional
authoring pages when a specific feature is needed. Verify features and command
options against the installed project version, since the online docs can
describe a newer release.

Use the Zensical site as a *style example*, not text to copy:

- Start pages with a short explanation of purpose and audience, then lead with
  the task or answer. Use descriptive headings and a predictable hierarchy.
- State prerequisites before steps; show concise, labeled examples and the
  expected result where useful. Explain placeholders and platform differences.
- Use navigation and links to separate tutorials, focused guides, and
  reference material instead of placing everything on one page.
- Use existing code-copy, tabs, admonitions, and other features only when they
  improve comprehension. Keep warnings prominent and use plain Markdown where
  it is sufficient.
- Write original project-specific prose and examples.

## Proposed site structure

Use a small, explicit navigation in `zensical.toml`; adjust the layout if the
source review reveals a clearer grouping. The initial site should cover:

1. **Home and getting started**: what the project does, CLI versus Python
   use, requirements, installation, and routes to the first-use tutorial and
   reference. Provide a short, end-to-end CLI tutorial: create an ESI app,
   prepare credentials, add a character, and obtain an authorization payload.
   Identify EVE SSO, callback, scopes, and browser prerequisites. Use
   placeholders, never real credentials or tokens.
2. **CLI guides and reference**: application directory and settings; credential
   and character management; authorization output; name lookup; database and
   config maintenance. Cover selectors, JSON input/output, quiet mode, error
   reporting, and help discovery where relevant. Describe reset and revoke
   effects and their differences before showing destructive commands.
3. **Python API guides and reference**: public package imports; settings
   resolution and initialization; the settings-driven manager factory and
   context-manager lifecycle; credential and character operations; the
   authorization callback and state verification; payload retrieval; lower
   level SQLite manager and protocol; models, exceptions, name lookup,
   maintenance, and host identity. Link examples to focused reference
   material rather than documenting private implementation as public API.
4. **Security and operations**: plaintext secret storage and filesystem
   protection, sensitive reports and output, backup and reset limitations, and
   single-process versus cross-process refresh coordination. Link to these
   warnings from the workflows where they matter.
5. **Troubleshooting and contributing**: actionable common errors grounded in
   current behavior; local documentation preview/build and links to existing
   contributor guidance. Avoid duplicating development workflow details that
   already have a maintained home.

Hand-written reference is sufficient for the first release. Investigate API
generation only if it demonstrably improves maintenance and is compatible with
the installed Zensical version; do not assume `mkdocstrings` is installed or
supported. Ask before adding or removing packages.

## Implementation sequence

1. **Inventory and verify.** Map each proposed page to relevant README
   sections, CLI help and implementation under
   [`cli/`](../../src/pfmsoft/eve_auth_manager/cli/), the public exports in
   [`__init__.py`](../../src/pfmsoft/eve_auth_manager/__init__.py), settings,
   service, models, and maintained tests. Confirm actual command options,
   defaults, return shapes, exceptions, filesystem effects, and lifecycle
   behavior. Record discrepancies for correction rather than copying stale
   examples.
2. **Design the reader journey.** Choose page filenames and navigation, decide
   what belongs in a tutorial versus reference, and identify the canonical home
   for each substantial topic. Keep the README useful on GitHub and package
   indexes, with a concise introduction and a practical quick start; link to
   the site only when a working published URL is confirmed. Avoid divergent
   duplicate instructions.
3. **Write the content.** Replace the starter home with the project landing
   page and create the guides and reference pages. Prefer complete, minimal
   examples over fragments; explain prerequisites, output, failure cases, and
   side effects. Preserve important existing security and concurrency
   guidance when reorganizing the README. Treat the starter Markdown demo as
   non-project content: remove it from navigation, and ask before deleting
   the file.
4. **Wire up the site.** Update the existing explicit navigation to include
   every intended page. Keep existing theme and extensions unless a focused
   change is justified. Verify relative links, nested navigation, and the
   configured site URL without assuming deployment has been enabled.
5. **Review and validate.** Perform the checks below and record results and
   any deferred work in this prompt. Update contributor-facing documentation
   if preview/build instructions change. Do not install packages without
   asking first, including through a `uv` command that would sync dependencies.
6. **Capture reusable lessons.** Update the skill notes below as the site is
   written, reviewed, and refined. After validation, summarize which patterns
   worked, which need more evidence, and what remains project-specific.

## Notes for a future pfmsoft Zensical skill

Maintain this section as a working record while creating the site. Distinguish
proposals from decisions and tested practices; link to representative pages,
configuration, and validation results as they become available. Do not treat
Eve Auth's application-specific behavior or untested preferences as rules for
every pfmsoft app.

### Style and reader experience

- **Applied in Eve Auth:** use direct, task-oriented headings and concise
  introductions; show prerequisites before a workflow, use clearly labeled
  placeholders and expected outputs, and put sensitive-output warnings next to
  commands. See the [tutorial](../../docs/getting-started.md) and
  [CLI guide](../../docs/cli.md). Use short prose and original examples rather
  than copying the Zensical site. These are candidates for shared conventions,
  not yet validated across other apps.
- **Applied in Eve Auth:** separate task guides from reference and operations;
  link the latter from relevant workflows. See the [landing page](../../docs/index.md)
  and [security guide](../../docs/security.md). Retain a useful standalone
  README because the site is not yet published.
- **Candidates to evaluate:** concise task-first introductions, descriptive
  headings, stated prerequisites, small examples with expected results, and
  prominent warnings near relevant operations. Use the Zensical site as a
  style reference, not a source of copied prose.
- **Record during refinement:** preferred voice, terminology, heading and page
  patterns, example and placeholder conventions, accessibility and responsive
  considerations, and when to use tabs, admonitions, or other visual features.
  Include links to project examples and reasons for choices.

### Reusable workflow and configuration

- **Verified here:** review the current source, public exports, CLI help,
  maintained tests, README, and existing Zensical configuration before writing.
  Run examples only with isolated data and mocked external boundaries; do not
  run real OAuth, reset, or revocation as documentation checks.
- **Verified here:** the existing Zensical 0.1.6 environment builds the seven
  project pages with explicit navigation and excludes the retained starter
  page using `exclude_docs`; see [`zensical.toml`](../../zensical.toml).
  A strict clean build succeeds. The local preview rendered navigation,
  copyable code and warnings, and search returned project results. Recheck
  syntax, available options, and rendering for other versions and projects.
- **Tradeoff:** retain `docs/markdown.md` without publishing or deleting it;
  explicit exclusion prevents stale template content from appearing in search.
  Publishing remains disabled rather than assuming a configured site URL is
  already live.
- **Record during refinement:** how to inventory a project's audiences and
  source of truth; choose navigation and page types; reconcile README and site
  content; verify examples; and review, build, and preview the result.
- Capture useful Zensical settings and features with their purpose, installed
  version or compatibility caveats, and the evidence that they work. Separate
  family-wide candidates from site-specific metadata, branding, dependencies,
  hosting, and application details that must be discovered for each project.
- Record failed approaches, tradeoffs, unresolved questions, and any approval
  or dependency requirements so the eventual skill does not repeat mistakes
  or assume setup and publishing are already in place.

### Handoff for later skill creation

Once the Eve Auth documentation has been reviewed and fine-tuned, consolidate
the validated notes into proposed shared conventions, examples, and a concise
quality checklist. Identify what the future skill must discover or ask about
for each app, and test the proposed guidance against another pfmsoft app before
claiming it is family-wide. Decide the skill's location, invocation conditions,
and maintenance approach when creating it; do not create or install the skill
as part of this plan without a separate task.

## Implementation and validation record

- Reviewed the linked Zensical getting-started, navigation, authoring, build,
  preview, and validation documentation; site settings and feature support
  were checked against the installed 0.1.6 release.
- Added the project pages and navigation, preserved the existing README quick
  start and security guidance, and noted the documentation source directory.
- Improved CLI help for unconfirmed credential removal and reports containing
  secrets. Three focused help tests failed before the change and passed after.
- `uv run --no-sync zensical build --clean --strict` succeeded. The generated
  search index contains project content and excludes the starter page.
  The local browser preview showed navigation, the tutorial, CLI warnings,
  copyable code, mobile-width layout, and search results.
- Checked 615 generated internal links and anchors. All 15 Python code blocks
  parse, and the embedded Typer example was exercised with mocked settings.
  API signature/reference notation is labeled separately as text.
- Focused CLI regression tests: 213 passed. Settings, service, and public API
  regression tests: 67 passed. Ruff check and format check passed on changed
  Python files. An additional 115 mocked tutorial and utility regression tests
  passed.
- The EVE Developers link redirects to sign-in; account-dependent registration
  and live OAuth were not exercised. The new documentation pages are not yet
  present on the main branch; no published-site link was added. Publishing and
  skill creation are deferred.

## Validation and acceptance

- Every proposed topic above is findable through navigation or a clearly
  labeled link, and starter content is no longer presented as project help.
- A new reader can follow installation and the first authorization journey
  without guessing prerequisites, replacing unmarked values, or exposing
  secrets. Check examples against actual CLI help, source, and tests; use
  mocked external services or safe isolated data for executable checks. Do
  not run live OAuth, revoke, reset, or alter user data as a documentation test.
- CLI reference and Python examples match the implemented commands, public
  exports, signatures, lifecycle, errors, and output. Security and
  cross-process refresh limitations remain visible.
- Using the existing project environment without syncing dependencies, check
  supported options with `uv run --no-sync zensical build --help`, then run
  `uv run --no-sync zensical build --clean --strict` if supported. Investigate
  warnings and broken links instead of suppressing them. If strict mode is
  unavailable, run the supported clean build, inspect its warnings, and note
  the limitation. Build validation does not replace checking external links.
- Preview with `uv run --no-sync zensical serve` and inspect navigation,
  representative pages, code blocks, warnings, search, and internal links in
  the browser, including a narrow viewport. Verify external links separately
  and record any that cannot be checked.
- Review the resulting diff for consistency with the README and existing
  maintained docs, accidental secrets, unsupported claims, and unrelated
  configuration changes. Documentation-only work does not require the Python
  test suite unless code or executable examples are changed.

## Decisions deferred

- **Publishing:** The configured URL and placeholder workflow do not establish
  a live site. Confirm hosting, deployment permissions, and timing before
  enabling GitHub Pages, editing workflows, or changing project documentation
  URLs. Validate deployment separately if approved.
- **Generated API reference or new tooling:** Decide only after evaluating
  actual need, compatibility, and maintenance cost; obtain package-change
  approval first.
- **Starter file deletion:** Obtain approval before deleting `docs/markdown.md`.
