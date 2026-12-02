# Changelog

## 0.1.1 - 2026-12-02

- **The users API takes only Auth's own answer.** A redirect is never followed, and each call asks for the answer
  Auth gives it: the person, the count, the 204. An answer of something in front of Auth - a gate, a captive portal,
  a host's "moved" page - throws (`NotAuthsAnswer`, an `Illuminate\Http\Client\RequestException`). Until now such
  a page made `delete()` return as done and `signOutEverywhere()` answer 0, and `find()` and `findByEmail()` read a
  person as not there - also for a page with a 404. "Nobody" is now Auth's own 404 alone.

## 0.1.0 - 2026-11-01

The first release.
