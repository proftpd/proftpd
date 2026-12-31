package ProFTPD::Tests::Modules::mod_sql_mysql;

use lib qw(t/lib);
use base qw(ProFTPD::TestSuite::Child);
use strict;

use File::Spec;
use IO::Handle;
use IO::Socket::INET;

use ProFTPD::TestSuite::FTP;
use ProFTPD::TestSuite::Utils qw(:auth :config :running :test :testsuite);

$| = 1;

my $order = 0;

my $TESTS = {
  sql_mysql_ssl_verify_identity_server_without_ssl => {
    order => ++$order,
    test_class => [qw(forking)],
  },

  sql_mysql_no_ssl_server_without_ssl => {
    order => ++$order,
    test_class => [qw(forking)],
  },

};

sub new {
  return shift()->SUPER::new(@_);
}

sub list_tests {
  return testsuite_get_runnable_tests($TESTS);
}

sub mysql_read_packet {
  my $conn = shift;

  # Three bytes for the length, and one for the sequence number.
  my ($header, $payload);
  return unless (read($conn, $header, 4) || 0) == 4;

  my $len = unpack('V', substr($header, 0, 3) . "\0");
  return '' if $len == 0;
  return unless (read($conn, $payload, $len) || 0) == $len;

  return $payload;
}

sub mysql_write_packet {
  my $conn = shift;
  my $seq = shift;
  my $payload = shift;

  print $conn substr(pack('V', length($payload)), 0, 3) . chr($seq) . $payload;
}

# A minimal MySQL server which does not support SSL/TLS, and accepts any
# password.  It writes the first byte of all received commands to the file.
sub mysql_server {
  my $listener = shift;
  my $commands_file = shift;

  local $SIG{PIPE} = 'IGNORE';

  open(my $fh, "> $commands_file") or die("Can't open $commands_file: $!");
  $fh->autoflush(1);

  my $conn = $listener->accept() or die("No MySQL connection: $!");
  print $fh "connect\n";

  # The capabilities are CLIENT_LONG_PASSWORD, CLIENT_CONNECT_WITH_DB,
  # CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, and CLIENT_PLUGIN_AUTH; but
  # not CLIENT_SSL.
  mysql_write_packet($conn, 0, chr(10) . "8.0.0\0" . pack('V', 1) .
    ('a' x 8) . "\0" . pack('v', 0x8209) . chr(33) . pack('v', 2) .
    pack('v', 0x0008) . chr(21) . ("\0" x 10) . ('b' x 12) . "\0" .
    "mysql_native_password\0");
  mysql_read_packet($conn);
  mysql_write_packet($conn, 2, "\0\0\0" . pack('v', 2) . pack('v', 0));

  while (my $packet = mysql_read_packet($conn)) {
    my $command = ord(substr($packet, 0, 1));

    # COM_QUIT
    last if $command == 1;

    print $fh "command $command\n";
    mysql_write_packet($conn, 1, "\xff" . pack('v', 1105) . '#HY000Error');
  }

  close($conn);
  close($fh);
}

sub mysql_server_without_ssl {
  my $self = shift;
  my $ssl_params = shift;
  my $expect_commands = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'sqlmysql');

  my $commands_file = File::Spec->rel2abs("$tmpdir/commands.txt");

  my $listener = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1',
    Listen => 5,
    Proto => 'tcp',
    Timeout => 10,
  ) or die("Can't listen on 127.0.0.1: $!");
  my $db_port = $listener->sockport();

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'sql:20',

    AuthOrder => 'mod_sql.c',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_sql.c' => {
        SQLAuthTypes => 'plaintext',
        SQLBackend => 'mysql',
        SQLConnectInfo => "proftpd\@127.0.0.1:$db_port user password PERSESSION $ssl_params",
        SQLLogFile => $setup->{log_file},
      },
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Fork the MySQL server
  $self->handle_sigchld();
  defined(my $mysql_pid = fork()) or die("Can't fork: $!");
  if ($mysql_pid == 0) {
    eval { mysql_server($listener, $commands_file) };
    exit($@ ? 1 : 0);
  }
  $listener->close();

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      # Allow for server startup
      sleep(1);

      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      eval { $client->login($setup->{user}, $setup->{passwd}) };
      unless ($@) {
        die("Login succeeded unexpectedly");
      }
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  kill('TERM', $mysql_pid);

  unless ($ex) {
    eval {
      open(my $fh, "< $commands_file") or die("Can't read $commands_file: $!");
      my $commands = join('', <$fh>);
      close($fh);

      $self->assert(qr/^connect/, $commands,
        test_msg("Expected connection to MySQL server"));

      if ($expect_commands) {
        $self->assert(qr/command/, $commands,
          test_msg("Expected commands for MySQL server"));

      } else {
        $self->assert($commands !~ /command/,
          test_msg("Got unexpected commands for MySQL server without SSL/TLS"));
      }
    };
    if ($@) {
      $ex = $@;
    }
  }

  test_cleanup($setup, $ex);
}

sub sql_mysql_ssl_verify_identity_server_without_ssl {
  my $self = shift;
  my $ca_file = File::Spec->rel2abs('t/etc/modules/mod_tls/ca-cert.pem');

  # The identity can only be verified if the server supports SSL/TLS.
  mysql_server_without_ssl($self,
    "ssl-ca:$ca_file ssl-verify-identity:true", 0);
}

sub sql_mysql_no_ssl_server_without_ssl {
  my $self = shift;

  mysql_server_without_ssl($self, '', 1);
}

1;
