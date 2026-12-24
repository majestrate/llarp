usage:

./make-bootstrap-list.sh $(find /var/lib/llarpd/nodedb $HOME/.llarpd/nodedb -name '*.signed' 2>/dev/null) > bootstrap.signed

The daemon looks for bootstrap.signed in the data directory:
  root:     /var/lib/llarpd/bootstrap.signed
  non-root: ~/.llarpd/bootstrap.signed
