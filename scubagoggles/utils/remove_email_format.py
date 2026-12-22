#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Simple script that removes all occurrences of "format: email" from a
data contract YAML file.  By default, the modified YAML is written to the
standard output stream.  Using the --overwrite (-w) option, the original
source file will be overwritten with the modified content.
"""

import argparse
import logging
import sys

from pathlib import Path

import yaml

EXIT_FAILURE = 1

EXIT_SUCCESS = 0

log = logging.getLogger(__name__)

logging.basicConfig(format = '(%(levelname)s): %(message)s')

LOG_LEVELS = ('debug', 'info', 'warning', 'error', 'critical')

DEFAULT_LOG_LEVEL = 'info'


def main():

    """
    :return: None (success), EXIT_SUCCESS, or EXIT_FAILURE
    """

    parser = define_parser()

    arguments = parser.parse_args()

    log_level = arguments.log

    if log_level not in LOG_LEVELS:
        log_level = [x for x in LOG_LEVELS if x.startswith(log_level)][0]

    log.setLevel(log_level.upper())

    source_file = arguments.sourceFile

    with source_file.open(encoding = 'utf-8') as in_stream:
        contract = yaml.safe_load(in_stream)

    modified = remove_email_format(contract)

    if modified:

        out_stream = (source_file.open('w', encoding='utf-8')
                      if arguments.overwrite else sys.stdout)

        try:

            if arguments.overwrite:
                log.info('Writing to %s', source_file)

            yaml.safe_dump(contract, out_stream, sort_keys=False)

        finally:

            if arguments.overwrite:
                out_stream.close()

    return EXIT_SUCCESS


def remove_email_format(node):

    """This is a recursive function that will remove the "format: email"
    "restriction" on the node.  This is intended to be called initially with the
    "top" YAML data structure.  A boolean is returned to indicate whether at
    least one node has been modified to remove the email format.
    """

    modified = False

    if isinstance(node, dict):

        if node.get('format') == 'email':
            del node['format']
            modified = True

        for value in node.values():
            modified = remove_email_format(value) or modified

    elif isinstance(node, list):

        for item in node:
            modified = remove_email_format(item) or modified

    return modified


def define_parser():

    """Parser definition for commands.
    """

    desc = 'Remove email format constraints from an Open Data Contract'

    parser = argparse.ArgumentParser(description = desc)

    parser.add_argument('sourceFile',
                        metavar = '<source-file>',
                        type = Path,
                        help = 'input data contract source file')

    parser.add_argument('--overwrite',
                        '-w',
                        action = 'store_true',
                        default = False,
                        help = 'overwrite the input source file')



    # Allow 1-character abbreviation for levels, as well as the full log level
    # names.

    parser.add_argument('--log',
                        '-l',
                        choices=('d', 'i', 'w', 'e', 'c') + LOG_LEVELS,
                        default = DEFAULT_LOG_LEVEL,
                        help = f'Level for message log (default: {DEFAULT_LOG_LEVEL})')

    return parser


if __name__ == '__main__':

    try:

        status = main()

        if status is None:
            status = EXIT_SUCCESS

    except RuntimeError as e:

        log.error(str(e))

        status = EXIT_FAILURE

    sys.exit(status)
