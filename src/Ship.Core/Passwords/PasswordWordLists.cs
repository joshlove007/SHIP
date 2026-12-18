namespace Ship.Core.Passwords;

/// <summary>
/// The short word lists <see cref="PasswordStrength"/> knows, most common first (the position is the rank). They're kept
/// small on purpose: the breached-password check is what catches real leaked passwords.
/// </summary>
internal static class PasswordWordLists
{
    /// <summary>Longer words than this aren't looked up.</summary>
    public const int LongestWord = 16;

    public static Dictionary<string, int> CommonPasswords { get; } = Rank(
        """
        password 123456 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123 baseball abc123 football monkey
        letmein 696969 shadow master 666666 qwertyuiop 123321 mustang 1234567890 michael 654321 superman 1qaz2wsx 7777777
        121212 000000 qazwsx 123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter buster soccer harley batman andrew
        tigger sunshine iloveyou 2000 charlie robert thomas hockey ranger daniel starwars 112233 george computer
        michelle jessica pepper 1111 zxcvbn 555555 11111111 131313 freedom 777777 pass maggie 159753 aaaaaa ginger princess
        joshua cheese amanda summer love ashley nicole chelsea biteme matthew access yankees 987654321 dallas austin thunder
        taylor matrix minecraft william corvette hello martin heather secret merlin diamond 1234qwer gfhjkm hammer silver
        222222 88888888 anthony justin test bailey q1w2e3r4t5 patrick internet scooter orange 11111 golfer cookie richard
        samantha bigdog guitar jackson whatever mickey chicken sparky snoopy maverick phoenix camaro peanut morgan welcome
        falcon cowboy ferrari samsung andrea smokey steelers joseph mercedes dakota arsenal eagles melissa boomer booboo spider
        nascar monster tigers yellow xxxxxx 123123123 gateway marina diablo bulldog qwer1234 compaq purple hardcore banana
        junior hannah 123654 porsche lakers iceman money cowboys 987654 london tennis 999999 ncc1701 coffee scooby 0000 miller
        boston q1w2e3r4 brandon yamaha chester mother forever johnny edward 333333 oliver redsox player nikita knight
        fender barney midnight please brandy chicago badboy slayer rangers charles angel flower bigdaddy rabbit wizard
        jasper enter rachel chris steven winner adidas victoria natasha 1q2w3e4r jasmine winter prince marine
        ghbdtn fishing cocacola casper james 232323 raiders 888888 marlboro gandalf asdfasdf crystal 87654321 12344321
        golden 8675309 panther lauren angela spanky thx1138 angels madison winston shannon mike toyota
        jordan23 canada sophie apples dick tiger razz 123abc pokemon qazxsw 55555 qwaszx muffin johnson murphy cooper
        jonathan david danielle 159357 jackie 1990 123456a 789456 turtle abcd1234 scorpion qazwsxedc 101010
        butter carlos password1 dennis slipknot qwerty123 booger asdf 1991 black startrek 12341234 cameron newyork rainbow
        nathan john 1992 rocket viking redskins butthead asdfghjkl 1212 sierra peaches gemini doctor wilson sandra helpme
        qwertyui victor florida dolphin pookie captain tucker blue liverpool theman bandit dolphins maddog packers jaguar
        nicholas united tiffany maxwell zzzzzz nirvana jeremy stupid monica elephant giants jackass hotdog
        rosebud success debbie mountain 444444 xxxxxxxx warrior 1q2w3e4r5t q1w2e3 123456q albert metallic lucky azerty 7777
        alex bond007 alexis 1111111 samson 5150 willie scorpio bonnie gators benjamin voodoo driver dexter 2112
        jason calvin freddy 212121 creative 12345a sydney rush2112 1989 asdfghjk red123 bubba 4815162342 passw0rd trouble
        gunner happy gordon legend jessie stella qwert eminem arthur apple nissan bear america 1qazxsw2
        nothing parker 4444 rebecca qweqwe garfield 01012011 beavis 69696969 jack asdasd december 2222 102030 252525 11223344
        magic apollo skippy 315475 kitten golf copper braves shelby godzilla beaver fred tomcat august buddy airborne
        1993 1988 lifehack qqqqqq brooklyn animal platinum phantom online xavier darkness blink182 power fish green 789456123
        voyager police travis 12qwaszx heaven snowball lover abcdef 00000 pakistan 007007 walter playboy blazer cricket sniper
        hooters donkey willow loveme saturn therock redwings bigboy pumpkin trinity williams nintendo digital destiny
        topgun runner marvin guinness chance bubbles testing fire november minnie mylove changeme admin administrator welcome1
        letmein1 password123 p@ssw0rd qwerty1 abc12345 login root default guest user temp temppass changeit secret123
        """);

    public static Dictionary<string, int> Words { get; } = Rank(
        """
        the you and that was for are with his they one have this from had not but what all were when your can said there use
        each which she how their will other about out many then them these some her would make like him into time has look
        two more write see number way could people than first water been call who oil its now find long down day did get come
        made may part love life home work family friend house world school city country company office team happy sunny
        spring summer autumn fall winter january february march april june july august september october november december
        monday tuesday wednesday thursday friday saturday sunday morning night today tomorrow yesterday weekend holiday
        christmas easter birthday welcome hello goodbye thanks please sorry secret private password passwd pass word key
        login admin user guest test demo default letmein access master system server network computer laptop office
        windows linux apple google microsoft android iphone samsung facebook twitter instagram amazon netflix
        red blue green yellow orange purple pink black white brown gray grey gold silver
        dog cat bird fish horse tiger lion bear wolf eagle shark dragon monkey snake rabbit turtle panda puppy kitty kitten
        football soccer baseball basketball hockey tennis golf cricket rugby boxing racing hunting fishing running
        music guitar piano rock jazz blues metal dance movie star moon sun sky sea ocean river lake mountain forest tree
        flower rose lily garden beach island paris london rome berlin tokyo texas california florida chicago boston
        dallas denver seattle miami york jersey america canada england france germany italy spain mexico china india
        coffee tea beer wine pizza burger cookie chocolate candy sugar honey cheese bread butter apple banana cherry
        lemon peach mango berry strawberry orange grape money cash dollar bank gold diamond crystal jewel queen king
        prince princess angel devil heaven hell god jesus church faith hope peace freedom power energy magic dream
        shadow ghost spirit soul heart mind body blood fire ice snow rain storm thunder lightning wind cloud
        baby boy girl man woman mother father mom dad sister brother son daughter uncle aunt grandma grandpa wife
        husband lover sweet sweetie honey darling babe bae cutie pretty beauty smile funny crazy cool super awesome
        best great good nice big little small old new young hot cold fast slow strong hard soft dark light
        michael john david james robert william richard thomas charles daniel matthew joseph mark paul steven andrew
        kevin brian george edward ryan jason jacob nicholas eric jonathan justin mary patricia jennifer linda
        elizabeth barbara susan jessica sarah karen nancy lisa betty margaret sandra ashley emily donna michelle
        dorothy carol amanda melissa deborah stephanie rebecca laura sharon cynthia kathleen amy angela anna emma
        olivia sophia isabella mia charlotte amelia harper evelyn abigail ella grace chloe victoria lily hannah
        liam noah oliver elijah lucas mason logan ethan aiden jackson sebastian henry alexander benjamin samuel
        """);

    private static Dictionary<string, int> Rank(string list)
    {
        var ranked = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var word in list.Split((char[])[' ', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (word.Length is >= 3 and <= LongestWord)
            {
                ranked.TryAdd(word, ranked.Count + 1);
            }
        }

        return ranked;
    }
}
