chrome.downloads.onChanged.addListener(function (d) {
  if (d.state && d.state.current === "complete") console.log("saved", d.id);
});
