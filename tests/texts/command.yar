// The string is in two halves, so this file doesn't match.
rule evil_command {
    meta:
        description = "A command that could be part of an attack"
        ice_about = "scripts"
    strings:
        $command = "start-someth\x69ng-evil"
    condition:
        $command
}
