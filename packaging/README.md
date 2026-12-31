# Packaging

# Linux System Service

Run Mycoria as a Linux systemd service, with its config, identity and state
in `/opt/mycoria`, which must be private, see [Install](../README.md#install):

    chmod 700 /opt/mycoria
    /opt/mycoria/mycoria config generate --dir /opt/mycoria
    cp packaging/mycoria.service /etc/systemd/system/mycoria.service
    systemctl enable mycoria
    systemctl start mycoria
    journalctl -fu mycoria

Open the [dashboard](../README.md#dashboard) at `http://router.myco`, or at `http://[fd00::b909]` if the
name does not work. If the config turns its login on, this prints a link that logs in:

    /opt/mycoria/mycoria dashboard --dir /opt/mycoria

# macOS System Service

Run Mycoria as a launchd service, which starts with your Mac, before anyone logs
in. With FileVault, it starts once someone has unlocked the disk. Its program,
config, identity, state and log are in `/opt/mycoria`, which only root can read.
On a Mac with an Intel processor, download `mycoria_darwin_amd64` instead:

    sudo install -d -o root -g wheel -m 700 /opt/mycoria
    sudo curl -fL -o /opt/mycoria/mycoria https://github.com/mycoria/mycoria/releases/latest/download/mycoria_darwin_arm64
    sudo chmod 755 /opt/mycoria/mycoria
    sudo /opt/mycoria/mycoria config generate --dir /opt/mycoria
    sudo curl -fL -o /Library/LaunchDaemons/org.mycoria.mycoria.plist https://raw.githubusercontent.com/mycoria/mycoria/master/packaging/org.mycoria.mycoria.plist
    sudo launchctl bootstrap system /Library/LaunchDaemons/org.mycoria.mycoria.plist
    sudo tail -f /opt/mycoria/mycoria.log

Open the [dashboard](../README.md#dashboard) at `http://router.myco`, or at `http://[fd00::b909]` if the
name does not work. If the config turns its login on, this prints a link that logs in:

    sudo /opt/mycoria/mycoria dashboard --dir /opt/mycoria

launchd starts the router again after a crash. Restart it yourself after a change
of the config:

    sudo launchctl kickstart -k system/org.mycoria.mycoria

To update, put a new file in place of the old one, on Intel again
`mycoria_darwin_amd64`. Don't write into the old file: macOS then kills the
program when it starts.

    sudo curl -fL -o /opt/mycoria/mycoria.new https://github.com/mycoria/mycoria/releases/latest/download/mycoria_darwin_arm64
    sudo chmod 755 /opt/mycoria/mycoria.new
    sudo mv /opt/mycoria/mycoria.new /opt/mycoria/mycoria
    sudo launchctl kickstart -k system/org.mycoria.mycoria

The log grows until you empty it, which works while the router runs. Don't rotate
it with `newsyslog`: the router would go on writing to the old file.

    sudo sh -c ': > /opt/mycoria/mycoria.log'

Stop the service and remove it, but keep the files in `/opt/mycoria`:

    sudo launchctl bootout system/org.mycoria.mycoria
    sudo rm /Library/LaunchDaemons/org.mycoria.mycoria.plist
