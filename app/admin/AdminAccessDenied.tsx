import Link from "next/link";

/** The OopsSec "Access Denied" card used by the admin sub-pages. */
export default function AdminAccessDenied({
  message,
  href = "/admin",
  label = "Back to Admin",
}: {
  message: string;
  href?: string;
  label?: string;
}) {
  return (
    <section className="container mx-auto px-4 py-16">
      <div className="mx-auto max-w-4xl">
        <div className="rounded-2xl bg-white p-12 text-center shadow-sm dark:bg-slate-800">
          <div className="mb-4 inline-flex h-16 w-16 items-center justify-center rounded-full bg-red-100 dark:bg-red-900/30">
            <svg
              className="h-8 w-8 text-red-600 dark:text-red-400"
              fill="none"
              stroke="currentColor"
              viewBox="0 0 24 24"
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={2}
                d="M6 18L18 6M6 6l12 12"
              />
            </svg>
          </div>
          <h2 className="mb-3 text-2xl font-bold text-slate-900 dark:text-slate-100">
            Access Denied
          </h2>
          <p className="mb-8 text-slate-600 dark:text-slate-400">{message}</p>
          <Link
            href={href}
            className="inline-block cursor-pointer rounded-xl bg-primary-600 px-6 py-3 font-semibold text-white shadow-md transition-all hover:bg-primary-700 hover:shadow-lg dark:bg-primary-500 dark:hover:bg-primary-600"
          >
            {label}
          </Link>
        </div>
      </div>
    </section>
  );
}

/** The OopsSec spinner block used while an admin page loads. */
export function AdminLoading({
  text,
  maxWidth = "max-w-6xl",
}: {
  text: string;
  maxWidth?: "max-w-6xl" | "max-w-4xl" | "max-w-3xl";
}) {
  return (
    <section className="container mx-auto px-4 py-16">
      <div className={`mx-auto ${maxWidth}`}>
        <div className="flex items-center justify-center py-20">
          <div className="text-center">
            <div className="mb-4 inline-block h-8 w-8 animate-spin rounded-full border-4 border-solid border-primary-600 border-r-transparent"></div>
            <p className="text-slate-600 dark:text-slate-400">{text}</p>
          </div>
        </div>
      </div>
    </section>
  );
}
