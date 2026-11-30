import React from "react";
import { createRoot } from "react-dom/client";
// Imported before App so its fetch wrapper is in place for every API call.
import AccessGate from "./access.jsx";
import App from "./App.jsx";
import "./styles.css";

createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <AccessGate>
      <App />
    </AccessGate>
  </React.StrictMode>
);
