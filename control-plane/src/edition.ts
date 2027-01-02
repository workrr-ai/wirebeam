import type { Edition, EditionFeatures } from "./types";

function readEnvString(env: object, key: string): string | undefined {
  const val = (env as Record<string, unknown>)[key];
  return typeof val === "string" && val.length > 0 ? val : undefined;
}

export function resolveEdition(env: object): { edition: Edition; features: EditionFeatures } {
  const explicit = readEnvString(env, "WIREBEAM_EDITION")?.toLowerCase();
  const hasCloudPro = Boolean((env as Record<string, unknown>).CLOUD_PRO);
  const edition: Edition =
    explicit === "selfhosted"
      ? "selfhosted"
      : explicit === "hosted"
        ? "hosted"
        : hasCloudPro
          ? "hosted"
          : "selfhosted";
  return {
    edition,
    features: {
      billing: edition === "hosted",
      ai_rules: false,
      unlimited_devices: true,
    },
  };
}

export function isPaidTier(tier: string | null | undefined): boolean {
  return tier === "paid" || tier === "fleet" || tier === "enterprise";
}

export function hasFleetAccess(tier: string | null | undefined, edition: Edition): boolean {
  return edition === "selfhosted" || tier === "fleet" || tier === "enterprise";
}
