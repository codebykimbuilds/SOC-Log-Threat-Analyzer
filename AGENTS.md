# AGENTS.md

## How I used AI

During this project I have used AI Chats as a sounding
board for different ideas and solutions.

Since I am still learning Bash and scripting in general
I have used AI to help me understand certain commands,
troubleshoot errors and find different ways to solve
problems.

Some examples of what I have used AI for:

- Brainstorming ideas for the project
- Getting help with writing code
- Understanding how AWK works
- Troubleshooting errors
- Discussing security risks
- Creating test cases
- Help with Git and GitHub
- Improving documentation

I have also asked AI to explain parts of the code
that I was unsure about and why certain solutions
would be better than others.

## Project structure

- analyzer.sh - Main script
- menu.sh - Interactive menu
- data/ - Log files and test data
- tests/ - Automated tests
- reports/ - Generated reports
- README.md - Project documentation
- VISION.md - Future plans for the project

## Rules for AI

When helping me with this project AI should:

- Keep the code simple and readable
- Follow the existing structure of the script
- Explain what the code does and why
- Use English comments in the code
- Avoid changing things unrelated to the task
- Suggest ways to test the changes

## Things AI should not do

- Read API keys and passwords and also not expose them if the find it
- Share sensitive log files
- Remove existing security checks
- Make live API requests without permission
- Push changes directly to main
- Merge pull requests without my approval

## Testing

Some of the commands I use to test my script:

- bash -n analyzer.sh
- shellcheck analyzer.sh
- bash tests/syslog.sh

I also test the script manually with different
log files, arguments and execution modes to see
if I get the expected results.

## Responsibility

Even though I have used AI during this project
I am responsible for the final result.

My goal with this project is to learn more about
scripting, automation and how these things can
be used within cybersecurity.
