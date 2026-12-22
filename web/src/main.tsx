import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource/tiro-devanagari-hindi/400.css";
import "./oglic/fonts.css";
import "./oglic/kit.css";
import "./styles.css";
import App from "./App";

// Set before the first paint. A script in the page itself would be refused by the site's security policy.
try {
  const t = localStorage.getItem("oglic-theme");
  document.documentElement.classList.toggle("dark", t === "dark" || (t !== "light" && matchMedia("(prefers-color-scheme: dark)").matches));
} catch {
  /* storage unavailable */
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
