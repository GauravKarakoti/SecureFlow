import { renderBrandSocialImage } from "@/lib/seo/og-image";
import { SITE_METADATA } from "@/lib/seo/metadata";

export const runtime = "nodejs";
export const alt = SITE_METADATA.ogImageAlt;
export const size = {
  width: SITE_METADATA.ogImageWidth,
  height: SITE_METADATA.ogImageHeight,
};
export const contentType = "image/png";

export default async function OpenGraphImage() {
  return renderBrandSocialImage();
}
