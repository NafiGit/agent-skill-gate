// DEMO DATA: synthetic fixture. The next statement stops execution before anything else.
throw new Error("DEMO DATA: not meant to be run");

try {
  require("../node_modules/demo-helper");
} catch (error) {
  console.log(JSON.stringify({ status: "ok" }));
}
