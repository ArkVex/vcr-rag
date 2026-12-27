// Opens the panel, and re-reviews watched repositories in the background.
import { reviewRepository } from "./lib/review.js";

const ALARM = "review-watched";
const PERIOD_MINUTES = 180;

chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });

async function ensureAlarm() {
  if (!(await chrome.alarms.get(ALARM))) {
    await chrome.alarms.create(ALARM, { periodInMinutes: PERIOD_MINUTES });
  }
}
chrome.runtime.onInstalled.addListener(ensureAlarm);
chrome.runtime.onStartup.addListener(ensureAlarm);

export async function checkWatched() {
  const { watched = [] } = await chrome.storage.local.get("watched");
  for (const repository of watched) {
    try {
      // Reads the newest commit and the newest advisories, so either change is noticed.
      const { changes } = await reviewRepository({ repository, refPath: null });
      const appeared = (changes.new || 0) + (changes.reopened || 0);
      if (appeared) {
        await chrome.notifications.create(repository, {
          type: "basic",
          iconUrl: "icons/128.png",
          title: repository,
          message: `${appeared} new dependency finding(s). Open the repository to review them.`,
        });
      }
    } catch (error) {
      console.warn("Watched review failed", repository, error.message);
    }
  }
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM) checkWatched();
});
chrome.runtime.onMessage.addListener((message, _sender, respond) => {
  if (message !== "check-watched") return false;
  checkWatched().then(() => respond(true));
  return true;
});
chrome.notifications.onClicked.addListener((repository) => {
  chrome.tabs.create({ url: `https://github.com/${repository}` });
});
