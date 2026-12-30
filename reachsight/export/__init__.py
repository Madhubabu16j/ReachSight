"""Read-only exporters. Each one runs the cloud's own command-line tool with YOUR login, and writes JSON files
that ReachSight reads offline. They only list and describe; they never change anything.

    reachsight export aws   --out aws-export   --region eu-west-1
    reachsight export azure --out azure-export
    reachsight export gcp   --out gcp-export   --project my-project
"""
