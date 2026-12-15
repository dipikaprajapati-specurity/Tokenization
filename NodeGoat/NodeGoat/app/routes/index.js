const SessionHandler = require("./session");
const ProfileHandler = require("./profile");
const BenefitsHandler = require("./benefits");
const ContributionsHandler = require("./contributions");
const AllocationsHandler = require("./allocations");
const MemosHandler = require("./memos");
const ResearchHandler = require("./research");
const tutorialRouter = require("./tutorial");
const ErrorHandler = require("./error").errorHandler;
// Used by the intentionally-vulnerable demo endpoints below (training only).
const { exec } = require("child_process"); // CWE-78 demo
const ProfileDAO = require("../data/profile-dao").ProfileDAO; // CWE-639 demo

const index = (app, db) => {

    "use strict";

    const sessionHandler = new SessionHandler(db);
    const profileHandler = new ProfileHandler(db);
    const benefitsHandler = new BenefitsHandler(db);
    const contributionsHandler = new ContributionsHandler(db);
    const allocationsHandler = new AllocationsHandler(db);
    const memosHandler = new MemosHandler(db);
    const researchHandler = new ResearchHandler(db);

    // Middleware to check if a user is logged in
    const isLoggedIn = sessionHandler.isLoggedInMiddleware;

    //Middleware to check if user has admin rights
    const isAdmin = sessionHandler.isAdminUserMiddleware;

    // The main page of the app
    app.get("/", sessionHandler.displayWelcomePage);

    // Login form
    app.get("/login", sessionHandler.displayLoginPage);
    app.post("/login", sessionHandler.handleLoginRequest);

    // Signup form
    app.get("/signup", sessionHandler.displaySignupPage);
    app.post("/signup", sessionHandler.handleSignup);

    // Logout page
    app.get("/logout", sessionHandler.displayLogoutPage);

    // The main page of the app
    app.get("/dashboard", isLoggedIn, sessionHandler.displayWelcomePage);

    // Profile page
    app.get("/profile", isLoggedIn, profileHandler.displayProfile);
    app.post("/profile", isLoggedIn, profileHandler.handleProfileUpdate);

    // Contributions Page
    app.get("/contributions", isLoggedIn, contributionsHandler.displayContributions);
    app.post("/contributions", isLoggedIn, contributionsHandler.handleContributionsUpdate);

    // Benefits Page
    app.get("/benefits", isLoggedIn, benefitsHandler.displayBenefits);
    app.post("/benefits", isLoggedIn, benefitsHandler.updateBenefits);
    /* Fix for A7 - checks user role to implement  Function Level Access Control
     app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits);
     app.post("/benefits", isLoggedIn, isAdmin, benefitsHandler.updateBenefits);
     */

    // Allocations Page
    app.get("/allocations/:userId", isLoggedIn, allocationsHandler.displayAllocations);

    // Memos Page
    app.get("/memos", isLoggedIn, memosHandler.displayMemos);
    app.post("/memos", isLoggedIn, memosHandler.addMemos);

    // Handle redirect for learning resources link
    app.get("/learn", isLoggedIn, (req, res) => {
        // Insecure way to handle redirects by taking redirect url from query string
        return res.redirect(req.query.url);
    });

    // ---------------------------------------------------------------------------
    // CWE-79: Cross-Site Scripting (XSS) -- Reflected
    // ---------------------------------------------------------------------------
    // INTENTIONALLY VULNERABLE (for security training / testing only).
    //
    // The `keyword` query-string parameter is attacker-controlled and is
    // concatenated straight into the HTML response with NO output encoding.
    // A browser therefore parses any injected markup/script as part of the page.
    //
    // Proof of concept:
    //   /search?keyword=<script>alert(document.cookie)</script>
    //
    // Because the session cookie is NOT set with httpOnly (see server.js, the
    // "Fix for A3 - XSS" block is commented out), injected script can read
    // document.cookie and exfiltrate the victim's connect.sid session cookie.
    //
    // THE FIX would be to HTML-encode the value before reflecting it, e.g.:
    //   const ESAPI = require("node-esapi");
    //   const safe = ESAPI.encoder().encodeForHTML(req.query.keyword || "");
    // ...and render `safe` instead of the raw value.
    app.get("/search", isLoggedIn, (req, res) => {
        const keyword = req.query.keyword || "";
        return res.send(
            "<!DOCTYPE html><html><head><title>Search</title></head><body>" +
            "<h1>Search Results</h1>" +
            // VULNERABLE: raw, unencoded reflection of user input -> CWE-79
            "<p>You searched for: " + keyword + "</p>" +
            "<p><a href=\"/dashboard\">&larr; Back to dashboard</a></p>" +
            "</body></html>"
        );
    });

    // ---------------------------------------------------------------------------
    // CWE-78: OS Command Injection
    // ---------------------------------------------------------------------------
    // INTENTIONALLY VULNERABLE (for security training / testing only).
    //
    // A "network diagnostics" tool that pings a host. The `host` query-string
    // value is concatenated straight into a shell command string and handed to
    // child_process.exec, which runs it through /bin/sh. Any shell metacharacter
    // (; | && ` $()) injected by the attacker is executed on the server.
    //
    // Proof of concept:
    //   /ping?host=127.0.0.1;id
    //   /ping?host=127.0.0.1 %26%26 cat /etc/passwd      (%26%26 = &&)
    //   /ping?host=`whoami`
    //
    // THE FIX: never build a shell string from user input. Validate the host
    // against a strict allow-list / IP regex, and use execFile("ping",
    // ["-c", "1", host]) with an argument array (no shell), e.g.:
    //   const { execFile } = require("child_process");
    //   if (!/^[a-zA-Z0-9.\-]+$/.test(host)) return res.status(400).send("bad host");
    //   execFile("ping", ["-c", "1", host], (e, stdout) => res.send(stdout));
    app.get("/ping", isLoggedIn, (req, res) => {
        const host = req.query.host || "127.0.0.1";
        // VULNERABLE: unsanitized user input in a shell command -> CWE-78
        exec("ping -c 1 " + host, (err, stdout, stderr) => {
            res.set("Content-Type", "text/plain");
            return res.send((stdout || "") + (stderr || "") + (err ? String(err) : ""));
        });
    });

    // ---------------------------------------------------------------------------
    // CWE-639: Authorization Bypass Through User-Controlled Key (IDOR)
    // ---------------------------------------------------------------------------
    // INTENTIONALLY VULNERABLE (for security training / testing only).
    //
    // This "API" returns a user's profile (SSN, DOB, bank account & routing) by
    // the `:userId` taken from the URL. The caller IS authenticated (isLoggedIn),
    // but the object key is fully user-controlled and is NEVER checked against
    // the session's own userId. So any logged-in user can read ANY other user's
    // sensitive record just by changing the number in the URL.
    //
    // Proof of concept (while logged in as user1, whose own id is e.g. 2):
    //   /api/profile/1     -> admin's profile
    //   /api/profile/3     -> another user's profile
    //
    // THE FIX: authorize the object against the session, don't trust the URL:
    //   const { userId } = req.session;
    //   if (parseInt(req.params.userId) !== parseInt(userId)) return res.sendStatus(403);
    app.get("/api/profile/:userId", isLoggedIn, (req, res, next) => {
        const profile = new ProfileDAO(db);
        // VULNERABLE: object key comes from the URL, not the session -> CWE-639
        profile.getByUserId(parseInt(req.params.userId), (err, doc) => {
            if (err) return next(err);
            return res.json(doc || {});
        });
    });

    // ---------------------------------------------------------------------------
    // CWE-862: Missing Authorization
    // ---------------------------------------------------------------------------
    // INTENTIONALLY VULNERABLE (for security training / testing only).
    //
    // An "admin" endpoint that dumps every user document (usernames, plaintext
    // passwords, SSNs, bank details). It has NO authorization middleware at all
    // -- no isLoggedIn, no isAdmin -- so ANY anonymous visitor can call it. The
    // sensitive function simply never checks whether the caller is allowed.
    //
    // Proof of concept (no login required):
    //   /admin/users
    //
    // THE FIX: require authentication AND an admin role check, e.g.:
    //   app.get("/admin/users", isLoggedIn, isAdmin, (req, res) => { ... });
    app.get("/admin/users", (req, res, next) => {
        // VULNERABLE: privileged data served with no authorization check -> CWE-862
        db.collection("users").find({}).toArray((err, users) => {
            if (err) return next(err);
            return res.json(users);
        });
    });

    // Research Page
    app.get("/research", isLoggedIn, researchHandler.displayResearch);

    // Mount tutorial router
    app.use("/tutorial", tutorialRouter);

    // Error handling middleware
    app.use(ErrorHandler);
};

module.exports = index;
