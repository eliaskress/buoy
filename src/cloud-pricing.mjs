export const cloudPlan = Object.freeze({
  version: "buoy_cloud_v1",
  includedRepositories: 10,
  baseMonthlyCents: 2900,
  additionalRepositoryMonthlyCents: 300,
});

export function monthlyQuote(repositories) {
  if (!Number.isSafeInteger(repositories) || repositories < 0)
    throw new RangeError("Enter a whole number of repositories, zero or greater.");
  const additional = Math.max(0, repositories - cloudPlan.includedRepositories);
  const additionalCents = additional * cloudPlan.additionalRepositoryMonthlyCents;
  const totalCents = cloudPlan.baseMonthlyCents + additionalCents;
  if (!Number.isSafeInteger(totalCents))
    throw new RangeError("Repository count exceeds the supported range.");
  return { additional, additionalCents, totalCents };
}
