"use client";

import { useState, useEffect, FormEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useConvex, useConvexAuth, useMutation } from "convex/react";
import { api } from "@/convex/_generated/api";
import { useAuth } from "@/hooks/useAuth";
import { errorMessage } from "@/lib/errors";

interface UserProfile {
  id: string;
  email: string;
  role: string;
  displayName: string | null;
  bio: string | null;
  address: {
    street: string;
    city: string;
    state: string;
    zipCode: string;
    country: string;
  } | null;
}

interface ExportResponse {
  data?: Record<string, unknown> | string;
  error?: string;
  format?: string;
}

const TAB_ACTIVE =
  "border-b-2 border-primary-600 text-primary-600 dark:border-primary-400 dark:text-primary-400";
const TAB_INACTIVE =
  "cursor-pointer text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100";
const LABEL_CLASS = "block text-sm font-medium text-slate-700 dark:text-slate-300";
const VALUE_CLASS =
  "mt-2 rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100";
const FIELD_INPUT_CLASS =
  "mt-2 block w-full rounded-lg border border-slate-300 bg-white px-4 py-3 text-slate-900 placeholder-slate-400 focus:border-primary-500 focus:outline-none focus:ring-2 focus:ring-primary-500 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100 dark:placeholder-slate-500";
const PRIMARY_BUTTON_CLASS =
  "cursor-pointer rounded-lg bg-primary-600 px-6 py-3 font-semibold text-white transition-colors hover:bg-primary-700 focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50";
const TOGGLE_CLASS =
  "peer h-6 w-11 rounded-full bg-slate-300 after:absolute after:left-[2px] after:top-[2px] after:h-5 after:w-5 after:rounded-full after:border after:border-slate-300 after:bg-white after:transition-all after:content-[''] peer-checked:bg-primary-600 peer-checked:after:translate-x-full peer-checked:after:border-white peer-focus:outline-none peer-focus:ring-4 peer-focus:ring-primary-300 dark:border-slate-600 dark:bg-slate-700 dark:peer-focus:ring-primary-800";

/** Must match the allow-list in convex/profile.ts (EXPORT_FIELDS). */
const EXPORT_FIELD_OPTIONS = [
  { value: "id", label: "User ID" },
  { value: "email", label: "Email" },
  { value: "role", label: "Role" },
  { value: "address", label: "Address" },
];

const PRIVACY_SETTINGS = [
  {
    title: "Marketing Emails",
    description: "Receive updates about new products and offers",
    defaultChecked: false,
  },
  {
    title: "Order Notifications",
    description: "Get notified about your order status",
    defaultChecked: true,
  },
  {
    title: "Data Analytics",
    description: "Help us improve by sharing usage data",
    defaultChecked: true,
  },
];

const LOGIN_REDIRECT = "/login?redirect=/profile";

export default function ProfileClient() {
  const { user, isLoaded, logout } = useAuth();
  const { isAuthenticated, isLoading: convexAuthLoading } = useConvexAuth();
  const convex = useConvex();
  const updateProfile = useMutation(api.profile.update);
  const router = useRouter();
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<
    "profile" | "privacy" | "data" | "support"
  >("profile");

  const [exportFormat, setExportFormat] = useState("json");
  const [selectedFields, setSelectedFields] = useState<string[]>([
    "id",
    "email",
    "role",
  ]);
  const [exportResult, setExportResult] = useState<ExportResponse | null>(null);
  const [isExporting, setIsExporting] = useState(false);

  const [displayName, setDisplayName] = useState("");
  const [bio, setBio] = useState("");
  const [isUpdatingProfile, setIsUpdatingProfile] = useState(false);
  const [profileUpdateSuccess, setProfileUpdateSuccess] = useState<
    string | null
  >(null);
  const [profileUpdateError, setProfileUpdateError] = useState<string | null>(
    null
  );

  const signedIn = Boolean(user);

  useEffect(() => {
    if (!isLoaded) return;
    if (!signedIn) {
      router.push(LOGIN_REDIRECT);
      return;
    }
    if (convexAuthLoading || !isAuthenticated) return;

    let cancelled = false;
    const fetchProfile = async () => {
      try {
        const data = await convex.query(api.profile.get, {});
        if (cancelled) return;
        setProfile(data);
        setDisplayName(data.displayName || "");
        setBio(data.bio || "");
      } catch {
        if (!cancelled) setProfile(null);
      } finally {
        if (!cancelled) setIsLoading(false);
      }
    };

    fetchProfile();
    return () => {
      cancelled = true;
    };
  }, [isLoaded, signedIn, isAuthenticated, convexAuthLoading, convex, router]);

  const handleExportData = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setIsExporting(true);
    setExportResult(null);

    try {
      const result = await convex.query(api.profile.exportData, {
        format: exportFormat,
        fields: selectedFields,
      });
      if ("csv" in result) {
        setExportResult({ data: result.csv, format: "csv" });
      } else {
        setExportResult({ data: result.data, format: "json" });
      }
    } catch (error) {
      setExportResult({ error: errorMessage(error, "Export failed") });
    } finally {
      setIsExporting(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    router.push(LOGIN_REDIRECT);
  };

  const handleProfileUpdate = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setIsUpdatingProfile(true);
    setProfileUpdateSuccess(null);
    setProfileUpdateError(null);

    try {
      const data = await updateProfile({ displayName, bio });
      setProfileUpdateSuccess("Profile updated successfully");
      setProfile((prev) =>
        prev
          ? {
              ...prev,
              displayName: data.user.displayName,
              bio: data.user.bio,
            }
          : prev
      );
    } catch (error) {
      setProfileUpdateError(errorMessage(error, "Failed to update profile"));
    } finally {
      setIsUpdatingProfile(false);
    }
  };

  if (isLoading) {
    return (
      <section className="container mx-auto px-4 py-16">
        <div className="mx-auto max-w-4xl">
          <div className="flex items-center justify-center py-20">
            <div className="text-center">
              <div className="mb-4 inline-block h-8 w-8 animate-spin rounded-full border-4 border-solid border-primary-600 border-r-transparent"></div>
              <p className="text-slate-600 dark:text-slate-400">Loading...</p>
            </div>
          </div>
        </div>
      </section>
    );
  }

  if (!profile) {
    return (
      <section className="container mx-auto px-4 py-16">
        <div className="mx-auto max-w-4xl text-center">
          <p className="text-slate-600 dark:text-slate-400">
            Please log in to view your profile.
          </p>
        </div>
      </section>
    );
  }

  return (
    <section className="container mx-auto px-4 py-16">
      <div className="mx-auto max-w-4xl">
        <div className="mb-8 flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-700">
          <button
            onClick={() => setActiveTab("profile")}
            className={`px-6 py-3 text-sm font-medium transition-colors ${
              activeTab === "profile" ? TAB_ACTIVE : TAB_INACTIVE
            }`}
          >
            Profile
          </button>
          <button
            onClick={() => setActiveTab("privacy")}
            className={`px-6 py-3 text-sm font-medium transition-colors ${
              activeTab === "privacy" ? TAB_ACTIVE : TAB_INACTIVE
            }`}
          >
            Privacy
          </button>
          <button
            onClick={() => setActiveTab("data")}
            className={`px-6 py-3 text-sm font-medium transition-colors ${
              activeTab === "data" ? TAB_ACTIVE : TAB_INACTIVE
            }`}
          >
            Data Export
          </button>
          <button
            onClick={() => setActiveTab("support")}
            className={`px-6 py-3 text-sm font-medium transition-colors ${
              activeTab === "support" ? TAB_ACTIVE : TAB_INACTIVE
            }`}
          >
            Support Access
          </button>
        </div>

        {activeTab === "profile" && (
          <div className="rounded-2xl border border-slate-200 bg-white p-8 shadow-lg dark:border-slate-800 dark:bg-slate-800">
            <h2 className="mb-6 text-2xl font-bold text-slate-900 dark:text-slate-100">
              Profile Information
            </h2>

            <div className="space-y-6">
              <div className="grid gap-6 md:grid-cols-2">
                <div>
                  <label className={LABEL_CLASS}>Email</label>
                  <p className={VALUE_CLASS}>{profile.email}</p>
                </div>
                <div>
                  <label className={LABEL_CLASS}>Role</label>
                  <p className={VALUE_CLASS}>{profile.role}</p>
                </div>
              </div>

              {/* OopsSec's profile endpoint never returns an address, so its
                  Address row never renders; RealSec matches what users saw.
                  The address is shown at checkout and in the data export. */}

              {profile.displayName && (
                <div>
                  <label className={LABEL_CLASS}>Display Name</label>
                  <p className={VALUE_CLASS}>{profile.displayName}</p>
                </div>
              )}

              {/* scorecard:start profile-bio-render */}
              {profile.bio && (
                <div>
                  <label className={LABEL_CLASS}>Bio</label>
                  {/* Self-XSS defence: the stored bio is rendered as a React text
                      child, so React escapes it — it is never parsed as markup, and
                      a stored script payload stays inert text, never a raw-HTML sink. */}
                  <div className={VALUE_CLASS}>{profile.bio}</div>
                </div>
              )}
              {/* scorecard:end profile-bio-render */}

              <div className="border-t border-slate-200 pt-6 dark:border-slate-700">
                <h3 className="mb-4 text-lg font-semibold text-slate-900 dark:text-slate-100">
                  Edit Profile
                </h3>
                <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
                  Customize your profile. Your bio is displayed as plain text.
                </p>

                {profileUpdateSuccess && (
                  <div className="mb-4 rounded-lg border border-green-200 bg-green-50 p-3 dark:border-green-800/50 dark:bg-green-900/20">
                    <p className="text-sm font-medium text-green-800 dark:text-green-200">
                      {profileUpdateSuccess}
                    </p>
                  </div>
                )}
                {profileUpdateError && (
                  <div className="mb-4 rounded-lg border border-red-200 bg-red-50 p-3 dark:border-red-800/50 dark:bg-red-900/20">
                    <p className="text-sm font-medium text-red-800 dark:text-red-200">
                      {profileUpdateError}
                    </p>
                  </div>
                )}

                <form onSubmit={handleProfileUpdate} className="space-y-4">
                  <div>
                    <label htmlFor="displayName" className={LABEL_CLASS}>
                      Display Name
                    </label>
                    <input
                      id="displayName"
                      type="text"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      placeholder="Enter your display name"
                      maxLength={50}
                      className={FIELD_INPUT_CLASS}
                    />
                  </div>
                  <div>
                    <label htmlFor="bio" className={LABEL_CLASS}>
                      Bio
                    </label>
                    <textarea
                      id="bio"
                      value={bio}
                      onChange={(e) => setBio(e.target.value)}
                      placeholder="Tell us about yourself..."
                      rows={4}
                      maxLength={500}
                      className={FIELD_INPUT_CLASS}
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={isUpdatingProfile}
                    className={PRIMARY_BUTTON_CLASS}
                  >
                    {isUpdatingProfile ? "Saving..." : "Save Profile"}
                  </button>
                </form>
              </div>

              <div className="border-t border-slate-200 pt-6 dark:border-slate-700">
                <h3 className="mb-4 text-lg font-semibold text-slate-900 dark:text-slate-100">
                  Your Activity
                </h3>
                <Link
                  href="/profile/gift-cards"
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-sm font-medium text-slate-700 transition-colors hover:border-primary-300 hover:text-primary-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-primary-500 dark:hover:text-primary-400"
                >
                  <svg
                    className="h-4 w-4"
                    fill="none"
                    stroke="currentColor"
                    viewBox="0 0 24 24"
                  >
                    <path
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      strokeWidth={2}
                      d="M12 8v13m0-13V6a2 2 0 112 2h-2zm0 0V5.5A2.5 2.5 0 109.5 8H12zm-7 4h14M5 12a2 2 0 110-4h14a2 2 0 110 4M5 12v7a2 2 0 002 2h10a2 2 0 002-2v-7"
                    />
                  </svg>
                  View sent gift cards
                </Link>
              </div>

              <div className="pt-6">
                <button
                  onClick={handleLogout}
                  className="cursor-pointer rounded-lg bg-red-600 px-6 py-3 font-semibold text-white transition-colors hover:bg-red-700 focus:outline-none focus:ring-2 focus:ring-red-500 focus:ring-offset-2"
                >
                  Log Out
                </button>
              </div>
            </div>
          </div>
        )}

        {activeTab === "privacy" && (
          <div className="rounded-2xl border border-slate-200 bg-white p-8 shadow-lg dark:border-slate-800 dark:bg-slate-800">
            <h2 className="mb-6 text-2xl font-bold text-slate-900 dark:text-slate-100">
              Privacy Settings
            </h2>

            <div className="space-y-6">
              {PRIVACY_SETTINGS.map((setting) => (
                <div
                  key={setting.title}
                  className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-700 dark:bg-slate-900"
                >
                  <div>
                    <p className="font-medium text-slate-900 dark:text-slate-100">
                      {setting.title}
                    </p>
                    <p className="text-sm text-slate-600 dark:text-slate-400">
                      {setting.description}
                    </p>
                  </div>
                  <label className="relative inline-flex cursor-pointer items-center">
                    <input
                      type="checkbox"
                      className="peer sr-only"
                      defaultChecked={setting.defaultChecked}
                    />
                    <div className={TOGGLE_CLASS}></div>
                  </label>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === "data" && (
          <div className="space-y-8">
            <div className="rounded-2xl border border-slate-200 bg-white p-8 shadow-lg dark:border-slate-800 dark:bg-slate-800">
              <h2 className="mb-6 text-2xl font-bold text-slate-900 dark:text-slate-100">
                Export Your Data
              </h2>
              <p className="mb-6 text-slate-600 dark:text-slate-400">
                In compliance with GDPR and privacy regulations, you can export
                your personal data. Select the fields you want to include in
                your export.
              </p>

              <form onSubmit={handleExportData} className="space-y-6">
                <div>
                  <label htmlFor="exportFormat" className={LABEL_CLASS}>
                    Export Format
                  </label>
                  <select
                    id="exportFormat"
                    value={exportFormat}
                    onChange={(e) => setExportFormat(e.target.value)}
                    className="mt-2 block w-full rounded-lg border border-slate-300 bg-white px-4 py-3 text-slate-900 focus:border-primary-500 focus:outline-none focus:ring-2 focus:ring-primary-500 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100"
                  >
                    <option value="json">JSON</option>
                    <option value="csv">CSV</option>
                  </select>
                </div>

                <fieldset>
                  <legend className={LABEL_CLASS}>Fields to Export</legend>
                  <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {EXPORT_FIELD_OPTIONS.map((field) => (
                      <label
                        key={field.value}
                        className={`flex cursor-pointer items-center gap-2 rounded-lg border px-4 py-3 transition-colors ${
                          selectedFields.includes(field.value)
                            ? "border-primary-500 bg-primary-50 text-primary-700 dark:border-primary-400 dark:bg-primary-900/20 dark:text-primary-300"
                            : "border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-slate-600"
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={selectedFields.includes(field.value)}
                          onChange={() =>
                            setSelectedFields((prev) =>
                              prev.includes(field.value)
                                ? prev.filter((f) => f !== field.value)
                                : [...prev, field.value]
                            )
                          }
                          className="h-4 w-4 rounded border-slate-300 text-primary-600 focus:ring-primary-500 dark:border-slate-600"
                        />
                        <span className="text-sm font-medium">
                          {field.label}
                        </span>
                      </label>
                    ))}
                  </div>
                </fieldset>

                <button
                  type="submit"
                  disabled={isExporting || selectedFields.length === 0}
                  className={PRIMARY_BUTTON_CLASS}
                >
                  {isExporting ? "Exporting..." : "Export Data"}
                </button>
              </form>
            </div>

            {exportResult && (
              <div className="rounded-2xl border border-slate-200 bg-white p-8 shadow-lg dark:border-slate-800 dark:bg-slate-800">
                <h3 className="mb-4 text-xl font-bold text-slate-900 dark:text-slate-100">
                  Export Result
                </h3>
                {exportResult.error ? (
                  <div className="rounded-lg border border-red-200 bg-red-50 p-4 dark:border-red-800/50 dark:bg-red-900/20">
                    <p className="font-medium text-red-800 dark:text-red-200">
                      {exportResult.error}
                    </p>
                  </div>
                ) : (
                  <pre className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100">
                    {exportResult.format === "csv"
                      ? String(exportResult.data)
                      : JSON.stringify(exportResult.data, null, 2)}
                  </pre>
                )}
              </div>
            )}
          </div>
        )}

        {/* OopsSec issues a reusable support-login token here (session
            fixation). RealSec never shares a session: support works from
            the ticket and the admin console. */}
        {activeTab === "support" && (
          <div className="rounded-2xl border border-slate-200 bg-white p-8 shadow-lg dark:border-slate-800 dark:bg-slate-800">
            <h2 className="mb-6 text-2xl font-bold text-slate-900 dark:text-slate-100">
              Support Access
            </h2>
            <p className="mb-6 text-slate-600 dark:text-slate-400">
              Our support team never needs your password, session or a login
              link to help you. Open a ticket describing the problem and we
              will reply by email; never share a sign-in code with anyone.
            </p>
            <Link
              href="/support"
              className="inline-block rounded-lg bg-primary-600 px-6 py-3 font-semibold text-white transition-colors hover:bg-primary-700 focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2"
            >
              Contact Support
            </Link>
          </div>
        )}
      </div>
    </section>
  );
}
