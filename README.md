# Request monitoring

The host mounts this package before the rate limiter. Generated apps cannot declare it. Mount setup, completion handling, the log reader and widget preparation run in fresh safe interpreters. The host supplies a private `cache` command for this application's monitor.

```tcl
package require ttrek-web-reqmon 0.4.0
set cache [::ttrek::web::adapters::cache_binding $backend $app_id m]
set settings [dict create capture_params true capture_bodies $isPreview \
    private_prefixes {/accounts /pay} revision $revision]
set service [::ttrek::web::reqmon::mount $router -cache $cache -settings $settings]
set rows [::ttrek::web::reqmon::logs $cache 50 $revision]
```

The monitor keeps the latest 10,000 buffered completions per app, newest first. It includes HTTP 429 responses and skips streamed responses. Unmatched requests use a single placeholder. A failed write leaves the response unchanged.

* `::ttrek::web::reqmon::logs $cache ?count?` returns up to 10,000 compact events, defaulting to 100. Each contains `{finished_seconds duration_ms method route_pattern status ?event_id?}`.
* Supplying a nonempty revision as the third argument returns matching Console rows with typed fields. The monitor joins the compact events with details by event ID. The latest 50 details expire after an hour of inactivity.
* `capture_params` and `capture_bodies` both default to false. The former records decoded query and path parameters. Repeated query names retain all values. The latter enables text request and response bodies up to 8,192 characters each. Use it only in Preview. For routes under `private_prefixes`, parameter values are masked and bodies are omitted. Common credential fields are redacted. Other text may still contain personal information.

The `reqmon/overview` widget requires `request_monitor.view`. It shows the last 100 route patterns and response times, plus mean duration over the last minute and hour. It reads only compact statistics.
