import type { MetadataRoute } from "next";
import { buildRobotsConfig } from "@/lib/seo/metadata";

export default function robots(): MetadataRoute.Robots {
  return buildRobotsConfig();
}
