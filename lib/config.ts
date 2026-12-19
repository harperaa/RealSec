/**
 * Public project links.
 *
 * RealSec's own repo and its in-repo documents (CHANGELOG, LICENSE, security
 * advisories) live under REALSEC_REPO. GITHUB_REPO and DOCS_SITE_URL point at
 * the UPSTREAM, deliberately vulnerable OopsSec Store this app is a secure port
 * of — kept only as credits (the footer "Insecure Reference" link, the Terms
 * attribution and the scorecard writeup links).
 */

// This app's own repo (public as of this release) and its in-repo documents.
export const REALSEC_REPO_SLUG = "harperaa/RealSec";
export const REALSEC_REPO = `https://github.com/${REALSEC_REPO_SLUG}`;
export const REALSEC_CHANGELOG_URL = `${REALSEC_REPO}/blob/main/CHANGELOG.md`;
export const REALSEC_LICENSE_URL = `${REALSEC_REPO}/blob/main/LICENSE`;
export const REALSEC_SECURITY_URL = `${REALSEC_REPO}/security/advisories`;

// The public Secure Vibe Coding OS repo this app is built with. Every
// user-visible prose mention of "Secure Vibe Coding OS" links here.
export const SECURE_VIBE_OS_URL = "https://github.com/harperaa/secure-vibe-coding-OS";

// Upstream OopsSec Store — credit/reference links only.
const DOCS_SITE_URL = "https://koadt.github.io/oss-oopssec-store";
export const DOCS_ROADMAP_URL = `${DOCS_SITE_URL}/roadmap`;
export const DOCS_AI_SETUP_URL = `${DOCS_SITE_URL}/ai-setup`;

export const GITHUB_REPO_SLUG = "kOaDT/oss-oopssec-store";
export const GITHUB_REPO = `https://github.com/${GITHUB_REPO_SLUG}`;
