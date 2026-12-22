# This file is part of OpenMediaVault Read-Only API (openmediavault-ro-api).
#
# @license   https://www.gnu.org/licenses/gpl-3.0.html GPL Version 3
# @author    shurushetr <shurushetr@gmail.com>
# @copyright Copyright (c) 2026 shurushetr
#
# WHY: OpenMediaVault 8's omv.deploy state dynamically includes every
# subdirectory under /srv/salt/omv/deploy/ as `- .<dir>`. Salt requires an
# init.sls entry point in each deploy state directory for `omv-salt stage run deploy`.

include:
  - .default
