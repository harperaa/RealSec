import AdminShell from "../AdminShell";
import ReviewsClient from "./ReviewsClient";

export default function AdminReviewsPage() {
  return (
    <AdminShell
      title="Review Moderation"
      subtitle="Manage and moderate customer reviews"
      loadingText="Loading reviews..."
      maxWidth="max-w-6xl"
    >
      <ReviewsClient />
    </AdminShell>
  );
}
