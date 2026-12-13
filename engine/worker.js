import { audit } from "../audit.js";
self.onmessage = ({ data }) => {
  try {
    const coordinates = [];
    const report = audit(
      data.text,
      (row) => coordinates.push(row),
      data.limits,
    );
    self.postMessage({ report, coordinates });
  } catch (error) {
    self.postMessage({ error: error.message });
  }
};
