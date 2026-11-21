// 主题先行：在首帧渲染前设置 data-theme，避免暗色闪白。
// 默认始终浅色——不跟随系统偏好；显式选择存 localStorage("sfss-theme")。
(function () {
  try {
    var saved = localStorage.getItem("sfss-theme");
    document.documentElement.setAttribute("data-theme",
      saved === "dark" ? "dark" : "light");
  } catch (e) {
    document.documentElement.setAttribute("data-theme", "light");
  }
})();
