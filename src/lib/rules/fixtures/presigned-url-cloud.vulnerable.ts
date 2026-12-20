// Positive fixtures for AWS, GCP, and Azure pre-signed URLs & SAS tokens (#2995)

export const AWS_LONG_LIVED_URL =
  "https://my-bucket.s3.us-east-1.amazonaws.com/backups/db.sql?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLERUN000000/20261201/us-east-1/s3/aws4_request&X-Amz-Date=20261201T000000Z&X-Amz-Expires=2592000&X-Amz-SignedHeaders=host&X-Amz-Signature=9f8e7d6c5b4a39281726354433221100fedcba9876543210";

export const GCP_NON_EXPIRING_OR_LONG_URL =
  "https://storage.googleapis.com/private-assets/keys.tar.gz?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=svc@proj.iam.gserviceaccount.com/20261201/auto/storage/goog4_request&X-Goog-Date=20261201T000000Z&X-Goog-Expires=1209600&X-Goog-SignedHeaders=host&X-Goog-Signature=4a5b6c7d8e9f00112233445566778899aabbccddeeff00112233";

export const AZURE_SAS_URL =
  "https://contoso.blob.core.windows.net/exports/users.csv?sv=2022-11-02&ss=b&srt=co&sp=rwdlac&se=2030-01-01T00:00:00Z&st=2026-12-01T00:00:00Z&spr=https&sig=AzUrEsAsSiGnAtUrE987654321AbCdEfGhIjKlMnOpQr%3D";
