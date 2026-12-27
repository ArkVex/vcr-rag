import { readDependencyFiles, resolveRevision } from "./github.js";
import { reviewFiles } from "./backend.js";

/** Read one repository revision from GitHub and have the local service assess it. */
export async function reviewRepository({ repository, refPath }, onStep = () => {}) {
  onStep("Reading the repository revision");
  const { revision, label } = await resolveRevision(repository, refPath);
  const source = await readDependencyFiles(repository, revision);
  if (source.files.length) onStep(`Checking ${source.files.length} dependency file(s)`);
  const review = await reviewFiles(repository, revision, source);
  review.label = label;
  review.skipped = [...source.skipped, ...review.failed];
  return review;
}
