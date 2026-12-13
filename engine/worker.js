import { maskedRows } from "./secrets.js";
import { audit } from "../audit.js";
self.onmessage = ({ data }) => {
  try {
    const coordinates = [];
    const report = audit(
      data.text,
      (row) => coordinates.push(row),
      data.limits,
    );
    const masked = maskedRows(coordinates, data.text.split("\n"));
    self.postMessage({ report, coordinates, masked });
  } catch (error) {
    self.postMessage({ error: error.message });
  }
};
