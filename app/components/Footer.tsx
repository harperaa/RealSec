import Link from "next/link";
import packageJson from "../../package.json";
import { DOCS_ROADMAP_URL, GITHUB_REPO } from "@/lib/config";

// This app's own repo (public as of this release). GITHUB_REPO stays pointed at
// the UPSTREAM public OopsSec repo, which other pages cross-reference and the
// "Insecure Reference" column below links to.
const REALSEC_REPO = "https://github.com/harperaa/RealSec";

type FooterLink = {
  label: string;
  href: string;
  external?: boolean;
};

/** In-app pages that double as challenge entry points. */
const ATTACK_SURFACE: FooterLink[] = [
  { label: "All Products", href: "/" },
  { label: "Contact Support", href: "/support" },
  { label: "AI Assistant", href: "/support/ai-assistant" },
  { label: "Live Stream", href: "/live" },
  { label: "Partner API", href: "/partners" },
  { label: "Admin", href: "/admin" },
];

const SECURITY: FooterLink[] = [
  { label: "Security Scorecard", href: "/security/scorecard" },
  { label: "Roadmap", href: DOCS_ROADMAP_URL, external: true },
];

// The deliberately vulnerable upstream this app is a secure port of. Only ever
// the upstream PUBLIC GitHub repo — never a running OopsSec instance, localhost,
// or any private oopssec repo.
const INSECURE_REFERENCE: FooterLink[] = [
  { label: "OSS OopsSec Store", href: GITHUB_REPO, external: true },
];

const LINK_CLASS =
  "text-slate-600 transition-colors hover:text-primary-600 dark:text-slate-400 dark:hover:text-primary-400";

function FooterColumn({
  title,
  links,
}: {
  title: string;
  links: FooterLink[];
}) {
  return (
    <div>
      <h4 className="mb-4 font-semibold text-slate-900 dark:text-slate-100">
        {title}
      </h4>
      <ul className="space-y-3 text-sm">
        {links.map(({ label, href, external }) => (
          <li key={href}>
            {external ? (
              <a
                href={href}
                target="_blank"
                rel="noopener noreferrer"
                className={LINK_CLASS}
              >
                {label}
              </a>
            ) : (
              <Link href={href} className={LINK_CLASS}>
                {label}
              </Link>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

export default function Footer() {
  return (
    <footer className="border-t border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
      <div className="container mx-auto px-4 py-12">
        <div className="grid grid-cols-1 gap-8 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <h3 className="mb-4 text-xl font-bold text-primary-600 dark:text-primary-400">
              RealSec Store
            </h3>
            <p className="mb-6 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              A more secure e-commerce application designed for modern web
              security training and educational purposes.
            </p>
            <div className="flex gap-4">
              <a
                href={REALSEC_REPO}
                target="_blank"
                rel="noopener noreferrer"
                className="text-slate-400 transition-colors hover:text-primary-600 dark:hover:text-primary-400"
                aria-label="RealSec GitHub repository"
              >
                <svg
                  className="h-6 w-6"
                  fill="currentColor"
                  viewBox="0 0 24 24"
                >
                  <path
                    fillRule="evenodd"
                    d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.531 1.032 1.531 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
                    clipRule="evenodd"
                  />
                </svg>
              </a>
            </div>
          </div>

          <FooterColumn title="Attack surface" links={ATTACK_SURFACE} />
          <FooterColumn title="Security" links={SECURITY} />
          <FooterColumn title="Insecure Reference" links={INSECURE_REFERENCE} />
        </div>

        <div className="mt-8 border-t border-slate-200 pt-8 dark:border-slate-800">
          <div className="flex flex-col items-center justify-between gap-4 md:flex-row">
            <p className="text-sm text-slate-600 dark:text-slate-400">
              {new Date().getFullYear()} RealSec Store.
              <span className="ml-2 text-xs text-slate-500 dark:text-slate-500">
                v{packageJson.version} · build{" "}
                {(process.env.VERCEL_GIT_COMMIT_SHA ?? "local").slice(0, 7)}
              </span>
            </p>
            <div className="flex gap-6 text-sm">
              <a
                href={`${GITHUB_REPO}/blob/main/CHANGELOG.md`}
                target="_blank"
                rel="noopener noreferrer"
                className={LINK_CLASS}
              >
                Changelog
              </a>
              <Link href="/terms" className={LINK_CLASS}>
                Terms of Service
              </Link>
              <a
                href={`${GITHUB_REPO}/blob/main/LICENSE`}
                target="_blank"
                rel="noopener noreferrer"
                className={LINK_CLASS}
              >
                MIT License
              </a>
            </div>
          </div>
        </div>
      </div>
    </footer>
  );
}
