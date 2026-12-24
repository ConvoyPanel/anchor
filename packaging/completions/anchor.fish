# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_anchor_global_optspecs
    string join \n h/help V/version
end

function __fish_anchor_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_anchor_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_anchor_using_subcommand
    set -l cmd (__fish_anchor_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c anchor -n "__fish_anchor_needs_command" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c anchor -n "__fish_anchor_needs_command" -s V -l version -d 'Print version'
complete -c anchor -n "__fish_anchor_needs_command" -f -a "serve" -d 'Run Anchor. anchor.service does this'
complete -c anchor -n "__fish_anchor_needs_command" -f -a "enroll" -d 'Connect this machine to a panel'
complete -c anchor -n "__fish_anchor_needs_command" -f -a "pin-panel-key" -d 'Trust the panel\'s key on a machine that is already connected'
complete -c anchor -n "__fish_anchor_needs_command" -f -a "validate" -d 'Check the configuration file without starting Anchor'
complete -c anchor -n "__fish_anchor_needs_command" -f -a "status" -d 'Show how the Anchor on this machine is doing'
complete -c anchor -n "__fish_anchor_needs_command" -f -a "health" -d 'Check that Anchor is running and answers'
complete -c anchor -n "__fish_anchor_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c anchor -n "__fish_anchor_using_subcommand serve" -s c -l config -d 'Anchor\'s configuration file' -r -F
complete -c anchor -n "__fish_anchor_using_subcommand serve" -s h -l help -d 'Print help'
complete -c anchor -n "__fish_anchor_using_subcommand enroll" -l panel-url -d 'The panel\'s address, as you open it in a browser' -r
complete -c anchor -n "__fish_anchor_using_subcommand enroll" -l token -d 'The token in the command Convoy shows. It works once and expires' -r
complete -c anchor -n "__fish_anchor_using_subcommand enroll" -l mode -d 'What this machine is: a Proxmox node (agent), or a relay for consoles' -r -f -a "agent\t''
relay\t''"
complete -c anchor -n "__fish_anchor_using_subcommand enroll" -s c -l config -d 'Where to write the configuration' -r -F
complete -c anchor -n "__fish_anchor_using_subcommand enroll" -l panel-key -d 'The fingerprint of the panel\'s key, as Convoy\'s command and `convoy panel-key` on the panel give it. Every reply from the panel has to be signed with this key. `first-use` takes the key the panel presents, for a link that never leaves the host' -r
complete -c anchor -n "__fish_anchor_using_subcommand enroll" -l panel-tls-sha256 -d 'Deprecated, replaced by --panel-key: the SHA-256 of a panel certificate no public CA issued' -r
complete -c anchor -n "__fish_anchor_using_subcommand enroll" -l bind-address -d 'Listen only on this address of the node, such as its Tailscale address, instead of on every address. The panel has to reach the node there. Written as `agent.bind_address`, which the panel never changes and enrolling again keeps' -r
complete -c anchor -n "__fish_anchor_using_subcommand enroll" -l insecure-skip-tls-verify -d 'Accept any certificate from the panel. Anyone on the network path can then read the token, the installation secret in the panel\'s reply, and all later traffic. Replies still have to be signed with the panel\'s key'
complete -c anchor -n "__fish_anchor_using_subcommand enroll" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c anchor -n "__fish_anchor_using_subcommand pin-panel-key" -s c -l config -d 'Anchor\'s configuration file' -r -F
complete -c anchor -n "__fish_anchor_using_subcommand pin-panel-key" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c anchor -n "__fish_anchor_using_subcommand validate" -s c -l config -d 'Anchor\'s configuration file' -r -F
complete -c anchor -n "__fish_anchor_using_subcommand validate" -s h -l help -d 'Print help'
complete -c anchor -n "__fish_anchor_using_subcommand status" -s c -l config -d 'Anchor\'s configuration file' -r -F
complete -c anchor -n "__fish_anchor_using_subcommand status" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c anchor -n "__fish_anchor_using_subcommand health" -s c -l config -d 'Anchor\'s configuration file' -r -F
complete -c anchor -n "__fish_anchor_using_subcommand health" -l url -d 'Ask at this address instead, without reading the configuration' -r
complete -c anchor -n "__fish_anchor_using_subcommand health" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c anchor -n "__fish_anchor_using_subcommand help; and not __fish_seen_subcommand_from serve enroll pin-panel-key validate status health help" -f -a "serve" -d 'Run Anchor. anchor.service does this'
complete -c anchor -n "__fish_anchor_using_subcommand help; and not __fish_seen_subcommand_from serve enroll pin-panel-key validate status health help" -f -a "enroll" -d 'Connect this machine to a panel'
complete -c anchor -n "__fish_anchor_using_subcommand help; and not __fish_seen_subcommand_from serve enroll pin-panel-key validate status health help" -f -a "pin-panel-key" -d 'Trust the panel\'s key on a machine that is already connected'
complete -c anchor -n "__fish_anchor_using_subcommand help; and not __fish_seen_subcommand_from serve enroll pin-panel-key validate status health help" -f -a "validate" -d 'Check the configuration file without starting Anchor'
complete -c anchor -n "__fish_anchor_using_subcommand help; and not __fish_seen_subcommand_from serve enroll pin-panel-key validate status health help" -f -a "status" -d 'Show how the Anchor on this machine is doing'
complete -c anchor -n "__fish_anchor_using_subcommand help; and not __fish_seen_subcommand_from serve enroll pin-panel-key validate status health help" -f -a "health" -d 'Check that Anchor is running and answers'
complete -c anchor -n "__fish_anchor_using_subcommand help; and not __fish_seen_subcommand_from serve enroll pin-panel-key validate status health help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
