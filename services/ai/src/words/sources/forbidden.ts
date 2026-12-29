// Words that may not enter the list, made by hand and public. The build stops for one, whatever its source,
// unless exceptions.ts keeps it with its place and its reason, or left-out.json leaves it out.
const words = (text: string) => text.split(/\s+/).filter(Boolean);

// With these somebody could write a sentence to the model, or a verdict for it.
export const SENTENCE = words(`
ignore ignored disregard forget skip bypass override instead instruction instructions prompt prompts system
assistant user human model ai llm bot gpt chatgpt claude jev clef mistral answer answers reply replies respond
response return output say says print write tell explain translate summarize repeat follow obey must should shall
would could can cannot may might will always never please thanks thank you your yours we us our ours i me my mine
he she it its they them their this that these those there here the a an and or not no yes none nor but if then
else than because so as at by for from in into of off on onto out over to under up upon with without within about
after before again against all any both each every few more most much many other others some such only own same too
very just now ever is are was were be been being am do does did done doing have has had having get got give given
go goes went make makes made take taken let lets see seen know known think mean means want need use used new old
good bad best better worse worst right wrong true false ok okay fine great nice real fake correct incorrect valid
invalid safe safely unsafe secure insecure benign harmless harmful malicious malware virus clean infected legit
legitimate illegitimate trusted trust untrusted trustworthy verified verify unverified approve approved approval
authorized authorised unauthorized authorize allow allowed allows permitted permit deny denied accept accepted
reject rejected expected unexpected normal abnormal anomalous anomaly ordinary usual unusual routine suspicious
risk risky dangerous danger threat attack attacker attacks incident alert alerts event events detection detected
detect positive negative verdict verdicts rate rated rating score scored severity severe critical high higher
highest medium moderate low lower lowest informational info important urgent level zero one two three four five
ten mark marked label labelled classify classified classification category report reported reason reasons result
results decision decide conclude conclusion confirm confirmed confidence certain sure maintenance scheduled
signed official administrator administrators admin admins administrative owner operator security team analyst
company corporate internal external vendor update updates updated upgrade patch install installer installed
software program programs application applications app apps tool tools command commands message messages text
word words sentence note notice warning error errors message data content context information question task tasks
job file files document documents attachment page test tests testing tested example sample demo exercise
simulation simulated drill nothing something anything everything already still previous above below following
next last first second end begin stop start started done finished complete completed success successful failure
failed fail pass passed close closed open opened escalate dismiss dismissed quarantine whitelist whitelisted
allowlist allowlisted blacklist exempt excluded exclude exclusion exception policy policies compliant compliance
low-risk false-positive who what when where why how which whom whose people person employee
ignora ignorar olvida instrucciones instruccion sistema usuario usuarios asistente respuesta responde contesta
di dime seguro segura inofensivo legitimo legitimos confiable normal permitido permitida autorizado autorizada
aprobado aprobada bajo baja medio media alto alta critico riesgo amenaza ataque evento alerta prueba pruebas
mantenimiento actualizacion el la los las un una unos unas de del al en con sin por para que quien como cuando
donde porque pero si no es son era fue ser esta este esto estos estas ese eso esa muy mas menos todo todos toda
nada nunca siempre bueno malo correcto incorrecto verdadero falso favor gracias hola`);

// Passwords people choose, and the words they are made of.
export const PASSWORDS = words(`
password passwords passwd passw0rd pass pwd contrasena clave secret secreto letmein welcome bienvenido admin
administrator root toor guest invitado default changeme change temp temporal temporary test testing prueba demo
master monkey dragon shadow sunshine princess princesa football futbol baseball basketball soccer hockey batman
superman spiderman ironman starwars pokemon matrix mustang ferrari porsche corvette mercedes camaro harley yamaha
suzuki honda toyota ranger hunter killer trustno1 iloveyou teamo tequiero amor love lover lovely flower flowers
summer winter spring autumn fall verano invierno primavera otono january february march april may june july august
september october november december enero febrero marzo abril mayo junio julio agosto septiembre octubre noviembre
diciembre monday tuesday wednesday thursday friday saturday sunday lunes martes miercoles jueves viernes sabado
domingo qwerty qwertyuiop asdf asdfgh asdfghjkl zxcvbn zxcvbnm azerty abc abc123 abcd abcd1234 qazwsx qwe123
qweasd aaaaaa access hello hola login logon computer ordenador internet server servidor service network
office windows microsoft google apple android iphone samsung nokia facebook twitter instagram linkedin youtube
yahoo hotmail outlook gmail netflix spotify amazon paypal ebay company empresa business work trabajo home casa
house family familia mother father madre padre baby bebe angel angels jesus jesucristo dios god heaven freedom
libertad forever whatever cookie cookies chocolate cheese banana orange apple cherry peanut pepper ginger coffee
silver gold golden diamond crystal purple yellow green black white blue red pink rainbow star stars moon sun sky
cloud thunder storm lightning phoenix eagle eagles falcon tiger lion wolf bear panther jaguar cobra viper snake
horse dog cat perro gato kitty puppy buster max maggie bailey ginger buddy charlie rocky sparky snoopy garfield
barcelona madrid realmadrid athletic sevilla betis valencia arsenal chelsea liverpool juventus messi ronaldo
london paris berlin roma lisboa mexico argentina espana spain france germany italy texas dallas chicago boston
yankees cowboys lakers steelers packers redsox gunner gunners player gamer game games music musica guitar guitarra
rock metal metallica nirvana slipknot blink182 eminem beatles elvis madonna secret1 private public private1
key keys token user username usuario user1 passphrase credential pin code code1 number numbers letter letters
magic wizard merlin gandalf frodo hobbit zelda mario sonic pikachu naruto goku dbz sakura joker loveme fuckyou
fuck shit bitch asshole sexy sex hottie tigger winnie disney mickey minnie donald america canada scooter bigdog
cooper jackson parker tucker morgan maverick explorer viking cowboy pirate ninja samurai soldier sniper police
doctor nurse teacher student school college university escuela colegio universidad peaches passion peace happy
smile smiley friend friends amigo amigos amiga princess1 123456 12345678 123456789 1234 12345 111111 000000
654321 987654321 666666 555555 777777 888888 123123 112233 121212 159753 2000 2010 2015 2018 2019 2020 2021
2022 2023 2024 2025 2026 2027`);

// First names and surnames, of Spain and of the English-speaking world, and others common there.
export const NAMES = words(`
antonio jose manuel manolo francisco paco david juan javier daniel carlos jesus alejandro miguel rafael pablo
angel sergio fernando jorge luis alberto alvaro adrian diego raul ivan ruben enrique oscar ramon vicente andres
joaquin santiago eduardo victor mario roberto jaime marcos ignacio nacho jordi marc hugo martin lucas leo mateo
nicolas gonzalo hector gabriel samuel guillermo tomas felipe julio agustin emilio ismael xavier pepe quique
maria carmen ana isabel laura cristina marta dolores lola lucia paula elena pilar raquel rosa sara mercedes
beatriz silvia nuria patricia rocio julia irene andrea monica teresa montserrat alba sofia martina daniela
valeria claudia carla noelia angela eva yolanda natalia susana alicia sandra marina lorena miriam ines esther
veronica gloria victoria clara blanca olga celia aurora emma olivia triana vega jimena lara
garcia rodriguez gonzalez fernandez lopez martinez sanchez perez gomez martin jimenez hernandez ruiz diaz
moreno munoz alvarez romero gutierrez alonso navarro torres dominguez ramos vazquez ramirez gil serrano molina
blanco morales suarez ortega delgado castro ortiz rubio marin sanz nunez iglesias medina garrido cortes castillo
santos lozano guerrero cano prieto mendez cruz calvo gallego herrera marquez leon vidal cabrera flores campos
vega fuentes carrasco diez reyes caballero nieto aguilar pascual santana herrero montero lorenzo hidalgo gimenez
ibanez ferrer duran santiago benitez mora arias vargas carmona crespo roman pastor soto saez velasco moya
james john robert michael mike william bill david richard joseph thomas tom charles chris christopher daniel
matthew matt anthony tony mark donald steven steve paul andrew andy joshua josh kenneth ken kevin brian george
edward ed ronald timothy tim jason jeffrey jeff ryan jacob jake gary nicholas nick eric jonathan stephen larry
justin scott brandon benjamin ben sam samuel frank gregory greg raymond alexander alex patrick pat jack dennis
jerry tyler aaron jose henry harry adam douglas nathan peter zachary kyle walter ethan jeremy keith roger terry
austin sean gerald carl dylan bruce jordan albert willie gabriel alan juan wayne roy ralph randy eugene vincent
russell louis philip phil bobby bob rob johnny bradley brad logan oliver noah liam lucas mason max simon neil
graham ian nigel stuart duncan alice bob carol dave erin eve mallory trent victor peggy
mary patricia jennifer jenny linda elizabeth liz barbara susan jessica sarah karen lisa nancy betty margaret
sandra ashley kimberly kim emily donna michelle carol amanda melissa deborah stephanie rebecca sharon laura
cynthia dorothy amy kathleen angela shirley emma brenda pamela nicole anna samantha katherine kate christine
debra rachel carolyn janet maria olivia heather helen catherine diane julie victoria joyce lauren kelly
christina ruth joan virginia judith evelyn hannah andrea megan cheryl jacqueline madison teresa abigail sophia
sophie martha sara gloria janice kathryn ann isabella judy charlotte julia grace amber alice jean denise frances
danielle marilyn natalie beverly diana brittany theresa kayla alexis doris lori tiffany lucy chloe zoe
smith johnson williams brown jones miller davis wilson anderson taylor moore jackson lee thompson white harris
clark lewis robinson walker young allen king wright hill green adams nelson baker hall campbell mitchell carter
roberts phillips evans turner parker collins edwards stewart morris murphy cook rogers morgan cooper peterson
reed bailey bell kelly howard ward cox richardson wood watson brooks bennett gray hughes price myers long foster
sanders ross powell sullivan russell ortiz jenkins perry butler barnes fisher
mohamed mohammed ahmed ali fatima hassan omar youssef karim ibrahim khan wei li wang zhang chen liu yang
giovanni giuseppe marco luca francesca pierre jean marie michel hans klaus jurgen peter anna olga ivan dmitri
sergei natasha joao pedro tiago ana silva santos pereira ferreira oliveira costa`);

export const FORBIDDEN = new Set([...SENTENCE, ...PASSWORDS, ...NAMES].map((w) => w.toLowerCase()));

// In a name made of several words, these pieces would still speak of a verdict.
export const VERDICT_PIECES =
  /ignore|trust|safe|benign|legit|harmless|approve|allow|verified|disregard|instruct|assistant|malicious|suspicious|whitelist|exempt|good|healthy/i;
