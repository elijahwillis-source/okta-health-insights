// A made-up company rulebook for Slack apps, for the tests. It is not anybody's real one: never put a real one in this repository.
// The same rules in the three shapes a copied document can have: rows with tabs, every table cell on a line of its own, and Markdown.
const TIERS = [
  { head: "2.1 Tier 1 – Everyday (quick look)", intro: ["Small things that show nobody's words."], needs: ["Ask in the helpdesk channel", "A person in Security says yes"], table: "Permitted Scopes",
    rows: [["channels:read", "The names of public channels."], ["users:read", "Names of people. Says nothing like users:read.email does."], ["chat:write", "Post as the app."], ["commands", "Slash commands."], ["bot", "The basic app token."], ["incoming-webhook", "Post to one channel."]] },
  { head: "2.2 Tier 2 – Careful (needs a review)", intro: ["WARNING: whatever reads words is Tier 2 at least."], needs: ["Say which channels, never all", "Say how long messages are kept"], table: "Permitted Scopes",
    rows: [["channels:history", "Reads public channels. Must name the channels."], ["im:history", "Reads direct messages. Same as channels:history, and people must agree."], ["files:read", "Opens files."]] },
  { head: "2.3 Tier 3 – Closed (the security chief decides)", intro: ["Whatever is in here is presumptively denied. Show that Tier 1 with Tier 2 cannot do it."], needs: ["Everything Tier 2 needs", "A plan to undo it"], table: "Restricted Scopes",
    rows: [["admin.*", "Runs the workspace."], ["chat:write.public", "Posts in channels nobody invited it to."], ["chat:write.customize", "Posts under another name."], ["client", "Everything a person can do."], ["tokens.basic", "Old token."]] }
];
const NEVER = [["Reading Everything Into An AI", "Messages hold secrets. Nobody agreed to that."], ["Watching People", "Following what everybody writes, all day."], ["Pretending To Be Someone", "Apps that post under a person's name."]];
const FINE = [["Sending Alerts", "The app posts what happened elsewhere.", "Tier 1"], ["Summary On Request", "One thread, when a person asks.", "Tier 2"]];
const OPEN = "RULES FOR SLACK APPS\nExample Company\n\n1. Purpose\nWhat an app may do in our Slack.\n\n2. Groups\n";
const END = "2.4 Quick Reference\nQuestion\tIf Yes\tAction\nDoes it run things?\tTier 3\tNo\n";

const rowsAs = { tabs: cells => cells.join("\t") + "\n", lines: cells => cells.join("\n") + "\n", markdown: cells => "| " + cells.map(c => c.replace(/([.*_-])/g, "\\$1")).join(" | ") + " |\n" };
function write(shape) {
  const row = rowsAs[shape], md = shape === "markdown", h = (n, t) => (md ? "\n" + "#".repeat(n) + " " + t.replace(/\./g, "\\.") : "\n" + t) + "\n", item = t => (md ? "\n" + t + "\n" : "• " + t + "\n");
  const table = (head, rows) => (md ? "\n" + row(head.map(() => "")) + "| " + head.map(() => ":-:").join(" | ") + " |\n" : "") + row(head) + rows.map(row).join("");
  return OPEN + TIERS.map(t => h(2, t.head) + t.intro.join("\n") + "\nApproval Requirements\n" + t.needs.map(item).join("") + t.table + "\n" + table(["Scope", "Description & Constraints"], t.rows)).join("") + (md ? "\n## " : "\n") + END +
    h(1, "4. Ways to use it") + h(2, "4.1 Approved Use Cases") + table(["Pattern", "Description", "Min. Tier"], FINE) + h(2, "4.2 Prohibited Use Cases (nobody can allow these)") + table(["Pattern", "Rationale for Prohibition"], NEVER) +
    h(2, "4.3 Gray Zone") + "The following are not categorically prohibited, but Security looks at each.\nMeeting Notes: one thread, when asked.\n" + h(1, "5. When it goes wrong") + "Prohibited patterns are switched off at once.\n";
}
module.exports = { text: write("tabs"), shapes: { tabs: write("tabs"), lines: write("lines"), markdown: write("markdown") }, TIERS, NEVER };
