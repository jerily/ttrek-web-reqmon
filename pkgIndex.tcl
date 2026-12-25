package ifneeded ttrek-web-reqmon::manifest 0.4.0 [list apply {{dir} {
    package require ttrek-web-core 0.3.0
    ::ttrek::web::core::register ttrek-web-reqmon $dir
    package provide ttrek-web-reqmon::manifest 0.4.0
}} $dir]
package ifneeded ttrek-web-reqmon 0.4.0 [list apply {{dir} {
    package require -exact ttrek-web-reqmon::manifest 0.4.0
    package require ttrek-web-adapters 0.2.0
    ::ttrek::web::adapters::register_middleware reqmon [file join $dir library reqmon.tcl]
    package provide ttrek-web-reqmon 0.4.0
}} $dir]
