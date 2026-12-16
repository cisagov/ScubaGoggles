"""
Class for parsing the config file and command-line arguments.
"""

import argparse
import logging

from pathlib import Path

import yaml

from scubagoggles.orchestrator import UserRuntimeError
from scubagoggles.reporter.md_parser import MarkdownParser
from scubagoggles.scuba_constants import BASELINE_ALIASES
from scubagoggles.utils import path_parser, replace_former_policy_ids


log = logging.getLogger(__name__)

def log_level(level):
    """Normalizes a given log level string.

    A complete upper-cased log level string is returned if the given string
    uniquely identifies one of the log levels.  The returned log level string
    may be passed to the logger routines.

    :param str level: abbreviation that uniquely identifies
        a log level (e.g., 'd', 'info', 'crit').

    :return: upper-cased log level string.
    """

    log_levels = ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')

    return_level = level.upper()

    if return_level not in log_levels:

        match_level = [x for x in log_levels if x.startswith(return_level)]

        if not match_level:
            raise RuntimeError(f'{level} - unrecognized log level')

        return_level = match_level[0]

    return return_level

class ScubaArgumentParser:
    """
    Class for parsing the config file and command-line arguments.
    """

    # Create a mapping of the long form of parameters to their short aliases
    _param_to_alias = {
        'baselines': 'b',
        'outputpath': 'o',
        'credentials': 'c'
    }

    def __init__(self, parser):
        self.parser = parser

    def parse_args(self, argv: list[str] | None = None) -> argparse.Namespace:
        """
        Parse the arguments without loading config file.

        :param argv: Arguments without the program name; None uses sys.argv[1:].
        """
        return self.parser.parse_args(argv)

    def parse_args_with_config(self, argv: list[str] | None = None) -> argparse.Namespace:
        """
        Parse the arguments and the config file, if provided, resolving any
        differences between the two.

        :param argv: Arguments without the program name; None uses sys.argv[1:].
        """
        args = self.parse_args(argv)

        self._start_logging(args)

        if 'breakglassaccounts' not in vars(args) or args.breakglassaccounts is None:
            args.breakglassaccounts = []

        if 'imapexclusions' not in vars(args) or args.imapexclusions is None:
            args.imapexclusions = []

        if 'sitesexclusions' not in vars(args) or args.sitesexclusions is None:
            args.sitesexclusions = []

        if not 'config' in vars(args) or not args.config:
            self.resolve_baseline_aliases(args)
            return args

        # Create a mapping of the short param aliases to the long form
        alias_to_param = {
            value: key for key, value in self._param_to_alias.items()
        }

        # Get the args explicitly specified on the command-line so we know
        # what should override the config file
        cli_args = self._get_explicit_cli_args(args, argv)

        with open(args.config, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)
        config_params = list(config)
        for param in config_params:
            # If the short form of a param was provided in the config,
            # translate it to the long form
            if param in alias_to_param:
                config[alias_to_param[param]] = config[param]
                param = alias_to_param[param]
            # If the param was specified in the command-line, the
            # command-line arg takes precedence
            if param in cli_args:
                continue
            vars(args)[param] = self._validate_argument(param, config[param])

        # Baseline and policy ID aliases must be resolved before the policy
        # IDs are validated against the baselines.
        self.resolve_baseline_aliases(args)
        self.resolve_policy_id_aliases(args)

        # Check for logical errors in the resulting configuration
        self.validate_config(args)

        # Return the args (argparse.Namespace)
        return args

    def _validate_argument(self, param, value):
        """Validate a config value using its argparse action, if it has one."""
        action = self._find_action(self.parser, param)
        if action is None:
            # Config files also support settings that are not CLI arguments.
            return value

        values = value
        takes_list = action.nargs == '+'
        if takes_list:
            if not isinstance(value, list):
                raise RuntimeError(
                    f'Config file parameter "{param}" must be a list'
                )
            if action.nargs == '+' and not value:
                raise RuntimeError(
                    f'Config file parameter "{param}" must contain at least '
                    'one value'
                )
        else:
            values = [value]

        validated_values = []
        for item in values:
            validated_value = self._validate_argument_value(param, item, action)
            validated_values.append(validated_value)

        if takes_list:
            return validated_values
        return validated_values[0]

    @classmethod
    def _find_action(cls, parser, param):
        """Find an argparse action by destination, including subparsers."""
        for action in parser._actions:  # pylint: disable=protected-access
            if action.dest == param:
                return action
            if isinstance(action, argparse._SubParsersAction):  # pylint: disable=protected-access
                for subparser in action.choices.values():
                    match = cls._find_action(subparser, param)
                    if match is not None:
                        return match
        return None

    @staticmethod
    def _validate_argument_value(param, value, action):
        """Validate and convert one config value using an argparse action."""
        if isinstance(action, (argparse._StoreTrueAction,  # pylint: disable=protected-access
                               argparse._StoreFalseAction)):  # pylint: disable=protected-access
            expected_type = bool
        elif action.type is path_parser:
            if not isinstance(value, (str, Path)):
                raise RuntimeError(
                    f'Config file parameter "{param}" must be a path string'
                )
            return path_parser(value)
        else:
            expected_type = action.type or str

        if (not isinstance(value, expected_type)
                or (expected_type is int and isinstance(value, bool))):
            raise RuntimeError(
                f'Config file parameter "{param}" must be of type '
                f'{expected_type.__name__}'
            )

        if action.choices is not None and value not in action.choices:
            choices = ', '.join(repr(choice) for choice in action.choices)
            raise RuntimeError(
                f'Invalid choice for config file parameter "{param}": '
                f'{value!r} (choose from {choices})'
            )

        return value

    @classmethod
    def _get_explicit_cli_args(cls, args: argparse.Namespace,
                               argv: list[str] | None = None) -> argparse.Namespace:
        """
        Return only the explicitly supplied arguments, without defaults.

        :param argv: Arguments without the program name; None uses sys.argv[1:].
        """
        # Build a secondary parser, configure the secondary parser to
        # suppress the default values so the secondary parser will only
        # contain the values explicitly specified on the command-line.
        aux_parser = argparse.ArgumentParser(argument_default=argparse.SUPPRESS)
        for arg, val in vars(args).items():
            dests = [f'--{arg}']
            # If the arg has a short form alias, add the short form as well
            if arg in cls._param_to_alias:
                dests.append(f'-{cls._param_to_alias[arg]}')
            # If the arg is a boolean, need to specify the store action
            # otherwise the boolean args will cause an error
            if isinstance(val, bool):
                aux_parser.add_argument(*dests, action='store_false')
            else:
                aux_parser.add_argument(*dests)
        cli_args, _ = aux_parser.parse_known_args(argv)
        return cli_args

    @staticmethod
    def resolve_baseline_aliases(args : argparse.Namespace) -> None:
        """
        Replace any baseline aliases in --baselines (e.g., "gemini") with the
        current baseline names (e.g., "si"), removing any duplicates.
        """

        if 'baselines' not in vars(args) or args.baselines is None:
            return

        baselines = []
        for baseline in args.baselines:
            baseline = BASELINE_ALIASES.get(baseline, baseline)
            if baseline not in baselines:
                baselines.append(baseline)

        args.baselines = baselines

    @staticmethod
    def resolve_policy_id_aliases(args : argparse.Namespace) -> None:
        """
        Replace any former policy IDs (e.g., GWS.GEMINI.1.1v1) in the policy
        omissions and annotations with the current policy IDs (e.g.,
        GWS.SI.1.1v1), warning the user to update the config file.
        """

        for option_name in ('omitpolicy', 'annotatepolicy'):
            policies = vars(args).get(option_name)
            if not isinstance(policies, dict):
                continue

            resolved, replaced = replace_former_policy_ids(policies)
            for former_id, current_id in replaced.items():
                log.warning('Config file parameter "%s" uses the former policy ID '
                            '%s, which is now %s. Please update the config file.',
                            option_name, former_id, current_id)

            setattr(args, option_name, resolved)

    @staticmethod
    def validate_config(args : argparse.Namespace) -> None:
        """
        Check for an logical errors in the advanced ScubaGoggles configuration
        options.
        """

        # Options read in from the configuration file must be converted to the
        # same data type that's defined in the corresponding command parser
        # definition (see the main module).  The following option values are
        # read as strings but are converted to Path.

        path_value_options = ('credentials',
                              'documentpath',
                              'opapath',
                              'outputpath',
                              'regopath')

        for option_name in path_value_options:
            if option_name in vars(args):
                option_value = getattr(args, option_name)
                if not isinstance(option_value, Path) and option_value is not None:
                    setattr(args, option_name, path_parser(option_value))

        if 'omitpolicy' in vars(args):
            ScubaArgumentParser.validate_omissions(args)

        if 'annotatepolicy' in vars(args):
            ScubaArgumentParser.validate_annotations(args)

        if 'imapexclusions' in vars(args):
            ScubaArgumentParser.validate_imap_exclusions(args)

        if 'sitesexclusions' in vars(args):
            ScubaArgumentParser.validate_sites_exclusions(args)

        # We want OrgName to be in PascalCase for consistency with ScubaGear.
        # But as all other options for ScubaGoggles are all lowercase, make
        # ScubaGoggles accept either orgname or OrgName to make things more
        # user friendly
        if 'orgname' in vars(args):
            vars(args)['OrgName'] = args.orgname
            del vars(args)['orgname']

        if 'orgunitname' in vars(args):
            vars(args)['OrgUnitName'] = args.orgunitname
            del vars(args)['orgunitname']

    @staticmethod
    def validate_omissions(args : argparse.Namespace) -> None:
        """
        Warn for any control IDs configured for omission that aren't in the
        set of IDs covered by the baselines specificied in --baselines.
        """

        md_products = set(args.baselines)

        # Parse the baselines to determine the set of valid control IDs
        md_parser = MarkdownParser(args.documentpath)
        baseline_policies = md_parser.parse_baselines(md_products)

        control_ids = set()
        for product_baseline in baseline_policies.values():
            for group in product_baseline:
                for control in group['Controls']:
                    control_ids.add(control['Id'].lower())

        # Warn for any unexpected IDs
        for control_id in args.omitpolicy:
            if control_id.lower() not in control_ids:
                log.warning('Config file indicates omitting %s but %s is not one of the '
                            'controls encompassed by the baselines indicated by the baselines '
                            'parameter. Control will not be omitted.', control_id, control_id)

    @staticmethod
    def validate_annotations(args : argparse.Namespace) -> None:
        """
        Warn for any control IDs configured for annotation that aren't in the
        set of IDs covered by the baselines specified in --baselines.
        """

        md_products = set(args.baselines)

        # Parse the baselines to determine the set of valid control IDs
        md_parser = MarkdownParser(args.documentpath)
        baseline_policies = md_parser.parse_baselines(md_products)

        control_ids = set()
        for product_baseline in baseline_policies.values():
            for group in product_baseline:
                for control in group['Controls']:
                    control_ids.add(control['Id'].lower())

        # Warn for any unexpected IDs
        for control_id in args.annotatepolicy:
            if control_id.lower() not in control_ids:
                log.warning('Config file adds annotations for %s, but %s is not one of the '
                            'controls encompassed by the baselines indicated by the baselines '
                            'parameter.', control_id, control_id)


    @staticmethod
    def validate_imap_exclusions(args: argparse.Namespace) -> None:
        """
        Validate and standardize structure of the IMAP exceptions.
        """

        if args.imapexclusions is None:
            args.imapexclusions = []

        validated_exclusions = []
        for exception in args.imapexclusions:
            validated_exclusion = {
                'ou': exception.get('ou', ''),
                'group': exception.get('group', ''),
                'justification': exception.get('justification', '')
            }
            if validated_exclusion['ou'] == '' and validated_exclusion['group'] == '':
                log.warning('Invalid entry in config file "imapexclusions": each entry must '
                            'specify at least an OU or a group.')
                continue
            validated_exclusions.append(validated_exclusion)
        args.imapexclusions = validated_exclusions

    @staticmethod
    def validate_sites_exclusions(args: argparse.Namespace) -> None:
        """
        Validate and standardize structure of the sites exceptions.
        """

        if args.sitesexclusions is None:
            args.sitesexclusions = []

        validated_exclusions = []
        for exception in args.sitesexclusions:
            validated_exclusion = {
                'ou': exception.get('ou', ''),
                'group': exception.get('group', ''),
                'justification': exception.get('justification', '')
            }
            if validated_exclusion['ou'] == '' and validated_exclusion['group'] == '':
                log.warning('Invalid entry in config file "sitesexclusions": each entry must '
                            'specify at least an OU or a group.')
                continue
            validated_exclusions.append(validated_exclusion)
        args.sitesexclusions = validated_exclusions

    @staticmethod
    def _start_logging(args: argparse.Namespace) -> None:

        """Initializes the logging for ScubaGoggles.  There are two command
        line arguments that apply to logging: the minimum severity level for
        logged messages and an optional output file.

        Messages are always written to the standard output stream, and
        optionally to a log file.  Users can suppress messages to standard
        output either by specifying the appropriate severity or by
        redirecting standard output.

        :param argparse.Namespace args: command line arguments.
        """

        console_handler = logging.StreamHandler()

        formatter = logging.Formatter('{levelname:8s} {message}', style='{')

        console_handler.setFormatter(formatter)

        log_handlers = [console_handler]

        if args.outputlog:

            # Log messages will be written to the given file.  Messages
            # written to the file contain a bit more information about
            # where they originated for debugging.

            try:
                if args.outputlog.is_dir():
                    raise UserRuntimeError(f'? {args.outputlog} - '
                                           'is a directory')

                file_handler = logging.FileHandler(args.outputlog,
                                                   mode='w',
                                                   encoding='utf-8')
            except PermissionError as pe:
                raise UserRuntimeError(f'? {args.outputlog} - cannot create log'
                                       ' file due to permission error') from pe

            file_format = ('{levelname} [{module}:{funcName}:{lineno}] '
                           '{message}')

            formatter = logging.Formatter(file_format, style='{')

            file_handler.setFormatter(formatter)

            log_handlers.append(file_handler)

        logging.basicConfig(level=log_level(args.log), handlers=log_handlers)
