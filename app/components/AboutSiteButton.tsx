"use client";

/**
 * Persistent reopen control for the first-visit WelcomePopup. Dispatches a
 * window CustomEvent the popup listens for. Kept as a tiny client island so the
 * Footer can stay a server component.
 */
export default function AboutSiteButton({
  className,
}: {
  className?: string;
}) {
  return (
    <button
      type="button"
      onClick={() => window.dispatchEvent(new Event("realsec:open-welcome"))}
      className={className}
    >
      About this site
    </button>
  );
}
