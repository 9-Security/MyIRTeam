rule MyIRTeam_Static_Fixture
{
    meta:
        purpose = "artifact-forensic integration test"
    strings:
        $marker = "MYIRTEAM_STATIC_FIXTURE" ascii
    condition:
        $marker
}
