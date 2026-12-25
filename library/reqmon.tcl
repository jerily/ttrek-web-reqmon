# All procedures in this file run in the safe interpreter.
proc ::app::private_field {name} {
    regexp -nocase {password|passwd|passphrase|secret|token|csrf|authorization|cookie|api[-_]?key|card[-_]?number|(^|[_-])(otp|code|pin|cvc|cvv|mfa)($|[_-])} $name
}

proc ::app::redact_json {node} {
    lassign $node type value
    switch -- $type {
        M {
            dict for {key field} $value {
                if {[private_field $key]} {
                    dict set value $key {S {[redacted]}}
                } else {
                    dict set value $key [redact_json $field]
                }
            }
        }
        L {set value [lmap item $value {redact_json $item}]}
    }
    return [list $type $value]
}

proc ::app::log_body {message private} {
    lassign $message type body
    if {$body eq {}} {return {}}
    if {$private} {return {[private body omitted]}}
    if {[string length $body] > 262144} {return {[oversized body omitted]}}
    if {$type ne {} && ![string match text/* $type] && ![string match application/*json $type] &&
        $type ni {application/x-www-form-urlencoded application/javascript application/xml}} {
        return {[binary body omitted]}
    }
    if {[string first \x00 $body] >= 0} {return {[binary body omitted]}}
    if {[string match application/*json $type] ||
        ($type in {{} text/plain} && [regexp {^\s*[\[\{]} $body])} {
        if {[catch {json json_to_typed $body} node]} {
            return {[invalid or oversized JSON omitted]}
        }
        set safe [redact_json $node]
        if {$safe ne $node} {set body [json typed_to_json $safe]}
    } elseif {$type eq "application/x-www-form-urlencoded" ||
              ($type in {{} text/plain} && [regexp {^[^=&\s]+=} $body])} {
        set fields {}
        foreach pair [split $body &] {
            set key [lindex [split $pair =] 0]
            if {[catch {decode_uri_component $key} name] || [private_field $name]} {
                set pair "$key=\[redacted\]"
            }
            lappend fields $pair
        }
        set body [join $fields &]
    } elseif {[regexp -nocase {\m(bearer|basic)\s+[a-z0-9._+/=-]+} $body]} {
        return {[private body omitted]}
    } elseif {[string first < $body] >= 0} {
        # A form can contain a CSRF token even outside the account mount.
        regsub -all -nocase {<(input|meta)\M[^>]*(csrf|token|password)[^>]*>} $body {[redacted]} body
    }
    if {[string length $body] > 8192} {return "[string range $body 0 8191]\n\[truncated\]"}
    return $body
}

proc ::app::fields {config} {
    if {[catch {logs 10000} events]} {return [dict create unavailable {BOOL true}]}
    set now [clock seconds]
    set minute 0
    set hour 0
    set minuteCount 0
    set hourCount 0
    foreach event $events {
        lassign $event finished duration
        if {$finished >= $now - 3600} {incr hour $duration; incr hourCount}
        if {$finished >= $now - 60} {incr minute $duration; incr minuteCount}
    }
    set recent {}
    foreach event [lrange $events 0 99] {
        lassign $event finished duration method path status
        set time [clock format $finished -format {%Y-%m-%d %H:%M:%S}]
        lappend recent [list M [dict create method [list S $method] path [list S $path] status [list S $status] \
            duration_ms [list S $duration] time [list S $time]]]
    }
    dict create recent [list L $recent] minute [list N [expr {$minute / max(1,$minuteCount)}]] \
        hour [list N [expr {$hour / max(1,$hourCount)}]]
}

proc ::app::mount {settings} {
    set config [dict merge {capture_params false capture_bodies false revision {} private_prefixes {}} $settings]
    foreach flag {capture_params capture_bodies} {
        if {![string is boolean -strict [dict get $config $flag]]} {error "Invalid $flag"}
    }
    return $config
}

proc ::app::parameters {query pathParams private} {
    set paths {}
    dict for {name value} $pathParams {
        if {$private || [private_field $name]} {
            set value {[redacted]}
        } elseif {[catch {decode_uri_component [string map {+ %2B} $value]} value]} {
            set value {[invalid encoding]}
        }
        dict set paths $name [list S $value]
    }
    set values {}
    if {[string length $query] <= 8192} {
        foreach pair [split $query &] {
            if {$pair eq {}} continue
            set cut [string first = $pair]
            if {$cut < 0} {set cut [string length $pair]}
            if {[catch {decode_uri_component [string range $pair 0 $cut-1]} name]} continue
            if {$private || [private_field $name]} {
                set value {[redacted]}
            } elseif {[catch {decode_uri_component [string range $pair $cut+1 end]} value]} {
                set value {[invalid encoding]}
            }
            dict lappend values $name [list S $value]
        }
    }
    set queries [dict map {key items} $values {
        if {[llength $items] == 1} {lindex $items 0} else {list L $items}
    }]
    dict create queryParams [list M $queries] pathParams [list M $paths]
}

# The compact history stays cheap to aggregate. Optional details are bounded
# independently and joined by event ID, even across concurrent completions.
proc ::app::leave {config input finished status} {
    set start [dict get $input reqmon_started]
    set method [dict get $input method]
    set pattern [dict get $input reqmon_route]
    set path [dict get $input path]
    set duration [expr {max(0, ($finished - $start) / 1000)}]
    set event [list [expr {$finished / 1000000}] $duration $method $pattern $status]
    if {[dict get $config capture_params] || [dict get $config capture_bodies]} {
        set id [public_id event]
        lappend event $id
    }
    cache lpush_trim events $event 10000
    if {![info exists id]} return
    set private false
    foreach prefix [dict get $config private_prefixes] {
        if {$path eq $prefix || [string first "$prefix/" $path] == 0} {set private true}
    }
    set details [dict create time [list N [expr {$finished / 1000}]]]
    if {[dict get $config capture_params]} {
        set details [dict merge $details [parameters [dict get $input query] [dict get $input params] $private]]
        if {$pattern eq "/:path(.*)" && $status == 200 && !$private} {dict set details path [list S $path]}
    }
    if {[dict get $config capture_bodies]} {
        foreach name {request response} {
            dict set details ${name}Body [list S [log_body [dict get $input $name] $private]]
        }
    }
    cache lpush_trim details [list $id [dict get $config revision] $details] 50 3600
}

proc ::app::logs {count {revision {}}} {
    if {![string is integer -strict $count] || $count < 1 || $count > 10000} {error "Invalid history size"}
    set events [cache lrange events 0 [expr {$count - 1}]]
    if {$revision eq {}} {return $events}
    set details {}
    foreach item [cache lrange details 0 49] {
        lassign $item id source fields
        if {$source eq $revision} {dict set details $id $fields}
    }
    set result {}
    foreach event $events {
        lassign $event finished duration method pattern status id
        if {![dict exists $details $id]} continue
        set entry [dict create method [list S $method] path [list S $pattern] status [list N $status] duration_ms [list N $duration]]
        lappend result [dict merge $entry [dict get $details $id]]
    }
    return $result
}
