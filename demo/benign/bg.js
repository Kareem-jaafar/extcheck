chrome.alarms.create("sweep", { periodInMinutes: 5 });
chrome.alarms.onAlarm.addListener(async () => {
  const tabs = await chrome.tabs.query({});
  for (const t of tabs) {
    if (t.id && !t.active) chrome.tabs.remove(t.id);
  }
});
